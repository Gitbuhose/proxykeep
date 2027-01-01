# SPDX-License-Identifier: GPL-3.0-or-later
"""An ACME client (RFC 8555) for one account, DNS-01 and commercial CAs with external
account binding.

Why not the `acme` library: it brings five more packages into the image (among them
`requests` with redirects and proxy variables of its own, and pyOpenSSL, which changes what
asyncssh accepts as a host certificate, see stage 3b), and the part that matters here –
finalise once, then ask for hours – is the part one has to write anyway. So every call goes
through `providers.exchange` like those to NPM: no redirects, no proxy from the environment,
a size limit and a deadline for the whole call.

Rules:
- Each method is one step and returns what the CA said; nothing waits in here. The order
  job decides when to ask again.
- A request is sent again only after `badNonce`: the CA then has not looked at it
  (RFC 8555 6.5). After a lost answer the caller reads the order; it never finalises twice.
- URLs come from the CA and are followed only over HTTPS.
- The CA's words (`detail`) are foreign text: cleaned and cut, for the log and the page.
"""

from __future__ import annotations

import hashlib
import re
import ssl
import time
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import httpx

from proxykeep.acme import jws
from proxykeep.certs import pem_blocks
from proxykeep.config import DOMAIN_RE
from proxykeep.providers import (
    HTTP,
    PROTOCOL,
    RATE_LIMITED,
    REDIRECT,
    TIMEOUT,
    WRITE_TIMEOUT,
    ProviderError,
    decode_json,
    exchange,
    make_client,
)

SYSTEM = "acme"
PROBLEM_PREFIX = "urn:ietf:params:acme:error:"
NONCE_RE = re.compile(r"[A-Za-z0-9_-]{1,512}")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,256}")         # at least 128 bits by the RFC (22 characters)
PROBLEM_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}")
NONCE_TRIES = 5                    # Pebble refuses some good nonces on purpose
STEP_BUDGET = 60.0                 # seconds after which a step sends nothing more
MAX_DETAIL = 300
MAX_URL = 2000
MAX_AUTHORISATIONS = 100
MAX_CERTS = 10
RETRY_MIN, RETRY_MAX = 1, 3600     # seconds of a Retry-After that is taken at its word

PENDING, READY, PROCESSING, VALID, INVALID = "pending", "ready", "processing", "valid", "invalid"
ORDER_STATES = {PENDING, READY, PROCESSING, VALID, INVALID}
AUTHORISATION_STATES = {PENDING, VALID, INVALID, "deactivated", "expired", "revoked"}
CHALLENGE_STATES = {PENDING, PROCESSING, VALID, INVALID}
DNS_01 = "dns-01"

# problem types the caller tells apart
BAD_NONCE, NO_ACCOUNT, NEEDS_BINDING, NOT_READY, SERVER_INTERNAL = (
    "badNonce", "accountDoesNotExist", "externalAccountRequired", "orderNotReady", "serverInternal")


@dataclass(frozen=True)
class Problem:
    """What the CA says about an error: the type without its prefix ("" for one that is not
    ACME's) and its text."""
    type: str
    detail: str


class AcmeError(ProviderError):
    """`kind` as with the other providers; `problem` is the CA's own word, if it gave one."""

    def __init__(self, kind: str, status: int | None = None, problem: Problem | None = None,
                 retry_after: int | None = None):
        super().__init__(SYSTEM, kind, status)
        self.problem, self.retry_after = problem, retry_after

    @property
    def type(self) -> str:
        return self.problem.type if self.problem else ""


@dataclass(frozen=True)
class Directory:
    new_nonce: str
    new_account: str
    new_order: str
    terms: str | None
    binding_required: bool


@dataclass(frozen=True)
class Account:
    url: str
    status: str
    created: bool = False


@dataclass(frozen=True)
class Challenge:
    url: str
    token: str
    status: str
    problem: Problem | None


@dataclass(frozen=True)
class Authorisation:
    url: str
    name: str                          # without `*.`
    wildcard: bool
    status: str
    dns: Challenge | None              # None: nothing to do any more, or the CA offers no DNS-01
    retry_after: int | None


@dataclass(frozen=True)
class Order:
    url: str
    status: str
    authorisations: tuple[str, ...]
    finalize: str
    certificate: str | None
    problem: Problem | None
    retry_after: int | None


def _text(value: object) -> str:
    if not isinstance(value, str):
        return ""
    clean = "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp", "Cs") else c for c in value[:4000])
    return " ".join(clean.split())[:MAX_DETAIL]


def parse_problem(value: object) -> Problem | None:
    if not isinstance(value, dict):
        return None
    kind = value.get("type")
    kind = kind.removeprefix(PROBLEM_PREFIX) if isinstance(kind, str) and kind.startswith(PROBLEM_PREFIX) else ""
    detail = _text(value.get("detail"))
    subs = value.get("subproblems")
    if isinstance(subs, list):
        # the name a refusal is about often stands only here
        more = [_text(s.get("detail")) for s in subs[:5] if isinstance(s, dict)]
        detail = "; ".join(d for d in [detail, *more] if d)[:MAX_DETAIL]
    return Problem(kind if PROBLEM_RE.fullmatch(kind) else "", detail)


def parse_retry_after(value: str | None, now: datetime | None = None) -> int | None:
    """Seconds, or an HTTP date; kept between RETRY_MIN and RETRY_MAX."""
    value = (value or "").strip()
    if not value:
        return None
    if value.isascii() and value.isdigit():
        seconds = int(value[:9])
    else:
        try:
            when = parsedate_to_datetime(value)
        except (ValueError, TypeError, OverflowError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = int((when - (now or datetime.now(UTC))).total_seconds())
    return max(RETRY_MIN, min(RETRY_MAX, seconds))


def checked_url(value: object) -> str:
    """An address the CA gave: HTTPS, with a host, without credentials."""
    if isinstance(value, str) and len(value) <= MAX_URL and value.isascii() and value.isprintable() \
            and " " not in value:
        try:
            parts = urlsplit(value)
            if parts.scheme == "https" and parts.hostname and parts.username is None and parts.password is None \
                    and not parts.fragment and parts.port != 0:
                return value
        except ValueError:
            pass
    raise AcmeError(PROTOCOL)


def _object(resp: httpx.Response) -> dict:
    try:
        data = decode_json(resp, SYSTEM)
    except ProviderError as exc:
        raise AcmeError(exc.kind, exc.status) from None
    if not isinstance(data, dict):
        raise AcmeError(PROTOCOL, resp.status_code)
    return data


def _state(data: dict, allowed: set[str]) -> str:
    status = data.get("status")
    if not isinstance(status, str) or status not in allowed:
        raise AcmeError(PROTOCOL)
    return status


def dns_name(name: str) -> str:
    """Where the TXT record of a name goes; the wildcard and its base share the place."""
    return "_acme-challenge." + name.removeprefix("*.")


class AcmeClient:
    """`account` is the account's URL at the CA, None before the registration. Without a key
    only the directory can be read (`use_key` hands it in later)."""

    def __init__(self, directory_url: str, key: jws.AccountKey | None, account: str | None = None, *,
                 verify: bool | ssl.SSLContext = True, timeout: float | httpx.Timeout = WRITE_TIMEOUT,
                 transport: httpx.BaseTransport | None = None):
        self._directory_url, self._key, self.account = directory_url, key, account
        self._directory: Directory | None = None
        self._nonce: str | None = None
        self._http = make_client("", verify=verify, timeout=timeout, transport=transport)

    def use_key(self, key: jws.AccountKey) -> None:
        self._key, self.account = key, None

    def __enter__(self) -> AcmeClient:
        return self

    def __exit__(self, *exc) -> None:
        self._http.close()

    # --- transport ----------------------------------------------------------------------

    def _exchange(self, method: str, url: str, **kw) -> httpx.Response:
        try:
            resp, _ = exchange(self._http, SYSTEM, method, url, **kw)
        except ProviderError as exc:
            raise AcmeError(exc.kind, exc.status) from None
        nonce = resp.headers.get("replay-nonce")
        self._nonce = nonce if nonce and NONCE_RE.fullmatch(nonce) else None
        if resp.is_redirect:
            raise AcmeError(REDIRECT, resp.status_code)
        if resp.status_code >= 300:
            try:
                problem = parse_problem(_object(resp))
            except AcmeError:                  # no JSON: a proxy or a web server on the way
                problem = None
            limited = resp.status_code == 429 or (problem is not None and problem.type == "rateLimited")
            raise AcmeError(RATE_LIMITED if limited else HTTP, resp.status_code, problem,
                            parse_retry_after(resp.headers.get("retry-after")))
        return resp

    def _fresh_nonce(self) -> str:
        nonce, self._nonce = self._nonce, None
        if nonce is None:
            self._exchange("HEAD", self.directory().new_nonce)
            nonce, self._nonce = self._nonce, None
            if nonce is None:
                raise AcmeError(PROTOCOL)
        return nonce

    def _post(self, url: str, payload: dict | None, *, with_key: bool = False,
              accept: str = "application/json") -> httpx.Response:
        if not with_key and self.account is None:
            raise AcmeError(HTTP, None, Problem(NO_ACCOUNT, ""))
        until = time.monotonic() + STEP_BUDGET
        for attempt in range(NONCE_TRIES):
            if attempt and time.monotonic() > until:       # each try may take two calls to their deadline
                raise AcmeError(TIMEOUT)
            body = jws.sign(self._key, url=url, nonce=self._fresh_nonce(), payload=payload,
                            account=None if with_key else self.account)
            try:
                return self._exchange("POST", url, json=body,
                                      headers={"Content-Type": "application/jose+json", "Accept": accept})
            except AcmeError as exc:
                if exc.type != BAD_NONCE or attempt == NONCE_TRIES - 1:
                    raise
        raise AssertionError("unreachable")

    # --- directory and account ------------------------------------------------------------

    def directory(self) -> Directory:
        if self._directory is None:
            data = _object(self._exchange("GET", self._directory_url))
            meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
            terms = meta.get("termsOfService")
            self._directory = Directory(
                checked_url(data.get("newNonce")), checked_url(data.get("newAccount")),
                checked_url(data.get("newOrder")),
                _text(terms) or None, meta.get("externalAccountRequired") is True)
        return self._directory

    def _account(self, resp: httpx.Response, url: str, *, bare: bool = False) -> Account:
        # `bare`: for a key it knows a CA may answer newAccount with nothing but the Location
        # (RFC 8555 7.3.1)
        status = VALID if bare and resp.status_code in (200, 201) and not resp.content.strip() \
            else _object(resp).get("status")
        if status not in (VALID, "deactivated", "revoked"):
            raise AcmeError(PROTOCOL, resp.status_code)
        return Account(url, status, resp.status_code == 201)

    def register(self, *, email: str | None, eab: tuple[str, bytes] | None) -> Account:
        """Create the account. Call only after the person agreed to the CA's terms. For a key
        the CA knows already it answers with the account that exists (RFC 8555 7.3.1)."""
        url = self.directory().new_account
        payload: dict = {"termsOfServiceAgreed": True}
        if email:
            payload["contact"] = [f"mailto:{email}"]
        if eab is not None:
            payload["externalAccountBinding"] = jws.binding(self._key, url=url, kid=eab[0], mac=eab[1])
        resp = self._post(url, payload, with_key=True)
        account = self._account(resp, checked_url(resp.headers.get("location")), bare=True)
        self.account = account.url
        return account

    def find_account(self, *, strict: bool = False) -> Account | None:
        """The account of this key, or None; never creates one. A CA that asks for the binding
        first (not measured) does not know the key either: one it knows needs no binding. With
        `strict` that is an error, not "no account"."""
        try:
            resp = self._post(self.directory().new_account, {"onlyReturnExisting": True}, with_key=True)
        except AcmeError as exc:
            if exc.type == NO_ACCOUNT or exc.type == NEEDS_BINDING and not strict:
                return None
            raise
        if resp.status_code != 200:            # 201: it made one although it was asked not to
            raise AcmeError(PROTOCOL, resp.status_code)
        account = self._account(resp, checked_url(resp.headers.get("location")), bare=True)
        self.account = account.url
        return account

    def read_account(self) -> Account:
        """The account at `account`, freshly from the CA. A POST-as-GET: Pebble refuses an
        update without changes (measured)."""
        resp = self._post(self.account or "", None)
        return self._account(resp, self.account or "")

    # --- orders ---------------------------------------------------------------------------

    def _order(self, resp: httpx.Response, url: str) -> Order:
        data = _object(resp)
        listed = data.get("authorizations")
        if not isinstance(listed, list) or not 0 < len(listed) <= MAX_AUTHORISATIONS:
            raise AcmeError(PROTOCOL, resp.status_code)
        cert = data.get("certificate")
        return Order(url, _state(data, ORDER_STATES), tuple(checked_url(a) for a in listed),
                     checked_url(data.get("finalize")),
                     checked_url(cert) if cert is not None else None, parse_problem(data.get("error")),
                     parse_retry_after(resp.headers.get("retry-after")))

    def new_order(self, names: tuple[str, ...]) -> Order:
        payload = {"identifiers": [{"type": "dns", "value": n} for n in names]}
        resp = self._post(self.directory().new_order, payload)
        return self._order(resp, checked_url(resp.headers.get("location")))

    def order(self, url: str) -> Order:
        return self._order(self._post(url, None), url)

    def authorisation(self, url: str) -> Authorisation:
        resp = self._post(url, None)
        data = _object(resp)
        ident = data.get("identifier")
        name = ident.get("value") if isinstance(ident, dict) and ident.get("type") == "dns" else None
        status = _state(data, AUTHORISATION_STATES)
        challenges = data.get("challenges")
        if not isinstance(name, str) or not DOMAIN_RE.fullmatch(name.lower().removeprefix("*.")) \
                or not isinstance(challenges, list) and status == PENDING:
            raise AcmeError(PROTOCOL, resp.status_code)
        dns = None
        # one that is valid already (reused for a later order) needs no challenge any more
        for item in challenges if status in (PENDING, INVALID) and isinstance(challenges, list) else ():
            if isinstance(item, dict) and item.get("type") == DNS_01:
                token = item.get("token")
                if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
                    raise AcmeError(PROTOCOL, resp.status_code)
                dns = Challenge(checked_url(item.get("url")), token, _state(item, CHALLENGE_STATES),
                                parse_problem(item.get("error")))
                break
        name = name.lower()
        return Authorisation(url, name.removeprefix("*."), data.get("wildcard") is True or name.startswith("*."),
                             status, dns, parse_retry_after(resp.headers.get("retry-after")))

    def dns_value(self, challenge: Challenge) -> str:
        """The content of the TXT record (RFC 8555 8.4)."""
        text = f"{challenge.token}.{jws.thumbprint(self._key)}"
        return jws.b64(hashlib.sha256(text.encode("ascii")).digest())

    def answer(self, challenge: Challenge) -> None:
        """Tell the CA that the record is there; it then looks by itself."""
        self._post(challenge.url, {})

    def finalize(self, order: Order, csr: bytes) -> Order:
        """Hand in the certificate request. Only for an order the CA just called `ready`;
        after a lost answer read the order again instead of calling this a second time."""
        if order.status != READY:
            raise AcmeError(HTTP, None, Problem(NOT_READY, ""))
        return self._order(self._post(order.finalize, {"csr": jws.b64(csr)}), order.url)

    def certificate(self, order: Order) -> str:
        """The chain as PEM, the server certificate first. Only its form is looked at here;
        what it is worth the upload's checks say."""
        if order.certificate is None:
            raise AcmeError(PROTOCOL)
        resp = self._post(order.certificate, None, accept="application/pem-certificate-chain")
        try:
            blocks = pem_blocks(resp.content.decode("ascii"))
        except UnicodeDecodeError:
            blocks = []
        if not 0 < len(blocks) <= MAX_CERTS:
            raise AcmeError(PROTOCOL, resp.status_code)
        return "\n".join(blocks) + "\n"
