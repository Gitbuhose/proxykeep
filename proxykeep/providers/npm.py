# SPDX-License-Identifier: GPL-3.0-or-later
"""Nginx Proxy Manager API client: version, sign-in, own user and permissions (stage 0),
proxy hosts and certificates (stage 1), a host's certificate (stage 2).

Measured against NPM 2.17.1:
- GET  /api/            -> {status, setup, version: {major, minor, revision}}, no sign-in
- POST /api/tokens      {identity, secret} -> {token, expires}; accounts with two-factor
                        sign-in answer with requires_2fa instead of a token. A refused sign-in
                        (wrong password, unknown e-mail, disabled account, account without a
                        password) is 400, not 401 (NPM's AuthError; measured on a real NPM
                        and in the CI job npm-live). So is a request NPM's schema refuses,
                        which ProxyKeep never sends; a 400 here therefore counts as "sign-in
                        refused". More than 10 failures a minute for one address and
                        account (measured) or 30 for one address (source) answer 429.
- GET  /api/users/me?expand=permissions -> {id, name, email, roles, permissions: {...}}
  Without expand the permissions are missing. A non-admin user needs visibility "all"
  and "manage" on proxy hosts and certificates.
- GET  /api/nginx/proxy-hosts?expand=access_list -> [{id, enabled, domain_names, forward_*,
                        certificate_id, ssl_forced, ..., meta: {nginx_online, nginx_err}}]
- GET  /api/nginx/certificates -> [{id, provider, nice_name, domain_names, expires_on, ...,
                        meta: {certificate, intermediate_certificate}}]
  `expires_on` was one hour off the real expiry in one installation; the expiry is read
  from the certificate itself (proxykeep.certs). Only where NPM gives no certificate
  (expected for Let's Encrypt, not measured) does `expires_on` stand in, marked as such.
  Other NPM versions may put more into `meta` (a private key); only the certificate
  blocks of the two public PEM fields are ever kept.
- PUT  /api/nginx/proxy-hosts/{id} {certificate_id} -> the host (measured in HomeKeep:
                        200, all other fields unchanged; 0.45 s for an enabled host because
                        of nginx -t and reload). The id is saved before the nginx test.
- GET  /api/nginx/proxy-hosts/{id} -> one host, as in the list
- POST /api/nginx/certificates {provider: "other", nice_name} -> the new entry with its id
- POST /api/nginx/certificates/{id}/upload multipart (certificate, certificate_key,
                        intermediate_certificate; only parts with a file name count) -> an
                        answer that holds the private key (NPM's source; never decoded here)
- GET  /api/nginx/certificates/{id} -> as in the list
- DELETE /api/nginx/certificates/{id} -> true; refused while any host uses it
  (stage 2b; measured in CI, see docs/design.md)

The token from POST /api/tokens lives 24 h. TokenCache keeps it in memory (never on disk)
so a page view does not sign in again each time. A cached token can stop working: 400 when
the account was disabled or deleted (measured in CI); from NPM's source only: 401 when the
password was changed since, 400 when expired (the cache keeps a token at most an hour),
500 when its signature no longer fits (a new keys.json) – the cached token is then dropped
without sending the request again.
After a 400 or 401 to the first request with a cached token, ProxyKeep signs in afresh:
a disabled account then shows as the clear "sign-in refused". Only after a 401 is the
request sent once more; after a 400 with a working sign-in, the 400 stands (NPM refused
the request itself, and a request must not go to NPM twice).
"""

from __future__ import annotations

import ssl
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from proxykeep.certs import pem_blocks
from proxykeep.providers import (
    AUTH,
    HTTP,
    PROTOCOL,
    TWO_FACTOR,
    Check,
    ProviderError,
    error_check,
    make_client,
    request_done,
    request_json,
)
from proxykeep.secret import Secret

SYSTEM = "npm"
PEM_TYPE = "application/x-pem-file"
NEEDED = {"visibility": "all", "proxy_hosts": "manage", "certificates": "manage"}
MAX_ITEMS = 5_000          # proxy hosts or certificates in one list; more is taken for a broken answer
TOKEN_MAX_AGE = 3600         # use a cached token at most this long ...
TOKEN_MARGIN = 300           # ... and never closer than this to its expiry


class TokenCache:
    """One NPM token per (URL, user), in memory only. Thread-safe: FastAPI runs page
    handlers in a thread pool."""

    def __init__(self, clock=time.time):
        self._lock = threading.Lock()
        self._clock = clock
        self._entries: dict[tuple[str, str], tuple[str, float]] = {}

    def get(self, key: tuple[str, str]) -> str | None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if self._clock() >= entry[1]:
                del self._entries[key]
                return None
            return entry[0]

    def put(self, key: tuple[str, str], token: str, expires: object) -> None:
        now = self._clock()
        until = now + TOKEN_MAX_AGE
        if isinstance(expires, str):
            when = parse_time(expires)
            until = min(until, when.timestamp() - TOKEN_MARGIN) if when else now + TOKEN_MARGIN
        if until <= now:
            return
        with self._lock:
            self._entries[key] = (token, until)

    def drop(self, key: tuple[str, str], token: str) -> None:
        with self._lock:
            if self._entries.get(key, ("",))[0] == token:
                del self._entries[key]


def parse_time(text: object) -> datetime | None:
    """NPM times: ISO 8601 ("...Z") or "YYYY-MM-DD HH:MM:SS"; without a zone they are UTC
    (measured in CI: `expires_on` matched the certificate's expiry in UTC)."""
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        when = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


@dataclass(frozen=True)
class ProxyHost:
    id: int
    enabled: bool
    domains: tuple[str, ...]           # lower case
    forward_scheme: str
    forward_host: str
    forward_port: int
    certificate_id: int                # 0 = no certificate
    ssl_forced: bool
    http2: bool
    hsts: bool
    websocket: bool
    block_exploits: bool
    caching: bool
    access_list_id: int                # 0 = none
    access_list_name: str | None
    nginx_online: bool | None          # None = NPM did not say
    advanced_config: bool              # only whether there is one, never its content
    locations: int


@dataclass(frozen=True)
class NpmCertificate:
    id: int
    name: str
    provider: str
    domains: tuple[str, ...]           # lower case, as NPM lists them
    certificate_pem: str | None        # certificate blocks only
    chain_pem: str | None
    expires_on: datetime | None        # NPM's own field: only a stand-in where there is no certificate
    certificate_given: bool = False    # meta.certificate had any content (readable or not)


def _int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _names(value) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(str(d).strip().lower().rstrip(".") for d in value if isinstance(d, str) and d.strip())


def _pem(value) -> str | None:
    blocks = pem_blocks(value)
    return "\n".join(blocks) + "\n" if blocks else None


def parse_proxy_host(item: dict) -> ProxyHost:
    meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
    online = meta.get("nginx_online")
    acl = item.get("access_list") if isinstance(item.get("access_list"), dict) else {}
    acl_id = _int(item.get("access_list_id"))
    acl_name = acl.get("name") if isinstance(acl.get("name"), str) else None
    locations = item.get("locations")
    return ProxyHost(
        id=_int(item.get("id")),
        enabled=bool(item.get("enabled")),
        domains=_names(item.get("domain_names")),
        forward_scheme=str(item.get("forward_scheme") or "")[:10],
        forward_host=str(item.get("forward_host") or "")[:255],
        forward_port=_int(item.get("forward_port")),
        certificate_id=max(0, _int(item.get("certificate_id"))),
        ssl_forced=bool(item.get("ssl_forced")),
        http2=bool(item.get("http2_support")),
        hsts=bool(item.get("hsts_enabled")),
        websocket=bool(item.get("allow_websocket_upgrade")),
        block_exploits=bool(item.get("block_exploits")),
        caching=bool(item.get("caching_enabled")),
        access_list_id=acl_id,
        access_list_name=(acl_name[:100] if acl_name else None) if acl_id else None,
        nginx_online=online if isinstance(online, bool) else None,
        advanced_config=bool(str(item.get("advanced_config") or "").strip()),
        locations=len(locations) if isinstance(locations, list) else 0,
    )


def parse_certificate(item: dict) -> NpmCertificate:
    meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
    return NpmCertificate(
        id=_int(item.get("id")),
        name=str(item.get("nice_name") or "")[:255],
        provider=str(item.get("provider") or "")[:40],
        domains=_names(item.get("domain_names")),
        certificate_pem=_pem(meta.get("certificate")),
        chain_pem=_pem(meta.get("intermediate_certificate")),
        expires_on=parse_time(item.get("expires_on")),
        certificate_given=isinstance(meta.get("certificate"), str) and bool(meta["certificate"].strip()),
    )


class NpmClient:
    def __init__(self, base_url: str, user: str, password: str, *, verify: bool | ssl.SSLContext = True,
                 timeout: float | httpx.Timeout = 10.0, transport: httpx.BaseTransport | None = None,
                 tokens: TokenCache | None = None):
        self._user = user
        self._password = password
        self._token: str | None = None
        self._tokens = tokens
        self._key = (base_url, user)
        # No keep-alive: every change to a host reloads NPM's nginx, which also serves the
        # admin port, and the old nginx worker closes an idle kept-alive connection without
        # reading a request already on its way ("server disconnected"; seen once on NPM,
        # reproduced with plain nginx). A connection it has just accepted is served to the
        # end (nginx source). See docs/design.md.
        self._http = make_client(base_url, verify=verify, timeout=timeout, transport=transport)

    def __enter__(self) -> NpmClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._token = None
        self._http.close()

    def info(self) -> tuple[dict, int]:
        data, ms = request_json(self._http, SYSTEM, "GET", "/api/")
        if not isinstance(data, dict) or not isinstance(data.get("version"), dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return data, ms

    def login(self) -> int:
        try:
            data, ms = request_json(self._http, SYSTEM, "POST", "/api/tokens",
                                    json={"identity": self._user, "secret": self._password})
        except ProviderError as exc:
            if exc.kind == HTTP and exc.status == 400:              # NPM refuses a sign-in with 400
                raise ProviderError(SYSTEM, AUTH, 400) from None
            raise
        if isinstance(data, dict) and data.get("requires_2fa"):
            raise ProviderError(SYSTEM, TWO_FACTOR)
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise ProviderError(SYSTEM, PROTOCOL)
        self._token = token
        if self._tokens is not None:
            self._tokens.put(self._key, token, data.get("expires"))
        return ms

    def _call(self, method: str, path: str, *, raw: bool = False, **kw):
        send = request_done if raw else request_json
        cached = False
        if self._token is None and self._tokens is not None:
            self._token = self._tokens.get(self._key)
            cached = self._token is not None
        if self._token is None:
            self.login()
        try:
            data, _ = send(self._http, SYSTEM, method, path, headers={"Authorization": f"Bearer {self._token}"}, **kw)
        except ProviderError as exc:
            if cached and exc.kind == HTTP and exc.status == 500:
                self._tokens.drop(self._key, self._token)   # maybe NPM's new keys.json: sign in next time
                self._token = None
                raise
            if not cached or not (exc.kind == AUTH or (exc.kind == HTTP and exc.status == 400)):
                raise
            self._tokens.drop(self._key, self._token)
            self._token = None
            self.login()               # raises "sign-in refused" for a disabled or deleted account
            if exc.kind != AUTH:
                raise                  # 400 although the account is fine: NPM refused the request itself
            # 401: the password was changed since; nothing happened, so send it once more
            data, _ = send(self._http, SYSTEM, method, path, headers={"Authorization": f"Bearer {self._token}"}, **kw)
        return data

    def _get(self, path: str):
        return self._call("GET", path)

    def _list(self, path: str) -> list[dict]:
        data = self._get(path)
        if not isinstance(data, list) or len(data) > MAX_ITEMS or not all(isinstance(i, dict) for i in data):
            raise ProviderError(SYSTEM, PROTOCOL)
        return data

    def proxy_hosts(self) -> list[ProxyHost]:
        return [parse_proxy_host(i) for i in self._list("/api/nginx/proxy-hosts?expand=access_list")]

    def certificates(self) -> list[NpmCertificate]:
        return [parse_certificate(i) for i in self._list("/api/nginx/certificates")]

    def proxy_host(self, host_id: int) -> ProxyHost:
        data = self._get(f"/api/nginx/proxy-hosts/{int(host_id)}")
        if not isinstance(data, dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return parse_proxy_host(data)

    def set_certificate(self, host_id: int, certificate_id: int) -> ProxyHost:
        """PUT with nothing but the certificate (measured: every other field stays; a
        non-admin may not send `advanced_config`, so the whole host is never sent back).
        NPM saves the id *before* its nginx test: after an error, read the host back."""
        data = self._call("PUT", f"/api/nginx/proxy-hosts/{int(host_id)}",
                          json={"certificate_id": int(certificate_id)})
        if not isinstance(data, dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return parse_proxy_host(data)

    def certificate(self, certificate_id: int) -> NpmCertificate:
        data = self._get(f"/api/nginx/certificates/{int(certificate_id)}")
        if not isinstance(data, dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return parse_certificate(data)

    def create_certificate(self, name: str) -> int:
        """An empty custom certificate; the files follow with upload_certificate()."""
        data = self._call("POST", "/api/nginx/certificates", json={"provider": "other", "nice_name": name})
        cid = _int(data.get("id")) if isinstance(data, dict) else 0
        if cid <= 0:
            raise ProviderError(SYSTEM, PROTOCOL)
        return cid

    def upload_certificate(self, certificate_id: int, certificate_pem: str, key: Secret,
                           chain_pem: str | None) -> None:
        """Multipart from memory; NPM takes only parts with a file name as files. NPM's
        answer holds the private key, so it is never decoded (only the status counts)."""
        files = {"certificate": ("certificate.pem", certificate_pem.encode("ascii"), PEM_TYPE),
                 "certificate_key": ("certificate_key.pem", key.reveal().encode("ascii"), PEM_TYPE)}
        if chain_pem:
            files["intermediate_certificate"] = ("intermediate_certificate.pem", chain_pem.encode("ascii"), PEM_TYPE)
        self._call("POST", f"/api/nginx/certificates/{int(certificate_id)}/upload", raw=True, files=files)

    def delete_certificate(self, certificate_id: int) -> None:
        """NPM refuses (400) while any host uses it, also host types we may not read. For a
        custom certificate it only marks the row deleted; its files stay on the NPM host."""
        self._call("DELETE", f"/api/nginx/certificates/{int(certificate_id)}", raw=True)

    def create_proxy_host(self, payload: dict) -> int:
        """POST a new proxy host (stage 3). NPM saves the row first and tests nginx after it;
        a failed test leaves the host saved with `nginx_online` false (source of 2.17.1) –
        the caller reads it back. Only the id of the answer is used."""
        data = self._call("POST", "/api/nginx/proxy-hosts", json=payload)
        hid = _int(data.get("id")) if isinstance(data, dict) else 0
        if hid <= 0:
            raise ProviderError(SYSTEM, PROTOCOL)
        return hid

    def delete_proxy_host(self, host_id: int) -> None:
        """NPM marks the row deleted, removes its nginx config and reloads (source of 2.17.1)."""
        self._call("DELETE", f"/api/nginx/proxy-hosts/{int(host_id)}", raw=True)

    def access_lists(self) -> list[tuple[int, str]]:
        """(id, name) of the access lists this user may read; ProviderError FORBIDDEN without
        the right."""
        out = []
        for item in self._list("/api/nginx/access-lists"):
            aid = _int(item.get("id"))
            name = item.get("name")
            if aid > 0:
                out.append((aid, name[:100] if isinstance(name, str) else f"#{aid}"))
        return sorted(out, key=lambda a: a[1].lower())

    def me(self) -> dict:
        data = self._get("/api/users/me?expand=permissions")
        if not isinstance(data, dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return data


def version_text(info: dict) -> str:
    v = info.get("version") or {}
    return f"{v.get('major', 0)}.{v.get('minor', 0)}.{v.get('revision', 0)}"


def check(base_url: str, user: str, password: str, *, verify: bool | ssl.SSLContext = True,
          transport: httpx.BaseTransport | None = None) -> list[Check]:
    out: list[Check] = []
    with NpmClient(base_url, user, password, verify=verify, transport=transport) as npm:
        try:
            info, ms = npm.info()
            out.append(Check("npm", "reachable", "ok", "detail.npm.version", {"version": version_text(info), "ms": ms}))
        except ProviderError as exc:
            out.append(error_check("npm", "reachable", exc))
            return out
        try:
            ms = npm.login()
            out.append(Check("npm", "login", "ok", "detail.npm.login", {"ms": ms}))
        except ProviderError as exc:
            out.append(error_check("npm", "login", exc))
            return out
        try:
            me = npm.me()
        except ProviderError as exc:
            out.append(error_check("npm", "user", exc))
            return out
        name = str(me.get("name") or me.get("nickname") or "?")[:80]
        roles = me.get("roles") if isinstance(me.get("roles"), list) else []
        is_admin = "admin" in roles
        out.append(Check("npm", "user", "warn" if is_admin else "ok",
                         "detail.npm.user_admin" if is_admin else "detail.npm.user", {"name": name}))
        perm = me.get("permissions")
        if is_admin:
            out.append(Check("npm", "permissions", "ok", "detail.npm.perm_admin"))
        elif isinstance(perm, dict):
            missing = [f"{k}={str(perm.get(k, '?'))[:20]}" for k, want in NEEDED.items() if perm.get(k) != want]
            if missing:
                out.append(Check("npm", "permissions", "warn", "detail.npm.perm_missing",
                                 {"missing": ", ".join(missing)}))
            else:
                out.append(Check("npm", "permissions", "ok", "detail.npm.perm_ok"))
        else:
            out.append(Check("npm", "permissions", "unknown", "detail.npm.perm_unknown"))
    return out
