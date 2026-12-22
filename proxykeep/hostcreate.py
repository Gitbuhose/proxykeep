# SPDX-License-Identifier: GPL-3.0-or-later
"""Create a proxy host in NPM, then its DNS rewrites (stage 3).

Checks before NPM sees anything (`check`), then `run`: log row, POST, read back, roll
back if the host is not what was sent or its nginx test failed, then the rewrites one
name after another (proxykeep.dnsedit). A failed rewrite never rolls the host back: the
host is fine, the DNS comparison shows the name and offers the repair.

From NPM 2.17.1's source, measured in CI where marked: NPM checks every name against all
host types, also those this user cannot see, and refuses with 400 ("… is already in use");
a non-admin may not send `advanced_config`; NPM saves the row before its nginx test, and
a failed test leaves the host saved with `nginx_online` false.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from sqlalchemy import Engine

from proxykeep import certcheck, changes, dnsedit
from proxykeep.inventory import Inventory
from proxykeep.providers import HTTP, NOT_FOUND, PROTOCOL, TIMEOUT, UNREACHABLE, ProviderError
from proxykeep.providers.dns.adguard import AdGuard
from proxykeep.providers.npm import NpmClient, ProxyHost

MAX_NAMES = 100             # NPM's schema
MAX_NAMES_TEXT = 30_000     # characters of the names field
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
NAME_RE = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+")
# a forward host may be a single label (a container name) and may hold underscores (Docker
# Compose names such as app_web_1)
_FLABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
FORWARD_RE = re.compile(rf"(?=.{{1,253}}$){_FLABEL}(?:\.{_FLABEL})*")
SCHEMES = ("http", "https")
# Only one create at a time per process: a double click must not create two hosts, and the
# search for a host whose answer was lost must not find the other request's host.
_LOCK = threading.Lock()
PENDING_WAIT = 10           # seconds to wait for NPM's nginx test on a host found after a lost answer


@dataclass(frozen=True)
class HostForm:
    names: str = ""
    scheme: str = "http"
    forward_host: str = ""
    forward_port: str = ""
    certificate_id: int = 0
    access_list_id: int = 0
    ssl_forced: bool = True
    http2: bool = True
    hsts: bool = True
    block_exploits: bool = True
    websocket: bool = True
    caching: bool = False
    rewrites: bool = True


def _int(text: object) -> int:
    try:
        value = int(str(text).strip())
    except (TypeError, ValueError):
        return -1
    return value


def _forward_ok(fwd: str) -> bool:
    """An IPv4 address, or a host name whose labels each hold a letter or digit; nothing that
    only looks like an address (192.0.2.256, 1.2.3, 0)."""
    if re.fullmatch(r"[0-9.]+", fwd):
        try:
            return ipaddress.ip_address(fwd).version == 4
        except ValueError:
            return False
    return bool(FORWARD_RE.fullmatch(fwd)) and all(re.search(r"[a-z0-9]", label) for label in fwd.split("."))


def form_from(data: dict[str, str]) -> HostForm:
    """The posted form; a box that is missing is off (browsers send only ticked boxes)."""
    on = lambda key: data.get(key) == "1"  # noqa: E731
    return HostForm(
        names=data.get("names", "")[:MAX_NAMES_TEXT], scheme=data.get("scheme", "http")[:10],
        forward_host=data.get("forward_host", "").strip()[:300], forward_port=data.get("forward_port", "").strip()[:10],
        certificate_id=max(_int(data.get("certificate_id", "0")), -1),
        access_list_id=max(_int(data.get("access_list_id", "0")), -1),
        ssl_forced=on("ssl_forced"), http2=on("http2"), hsts=on("hsts"), block_exploits=on("block_exploits"),
        websocket=on("websocket"), caching=on("caching"), rewrites=on("rewrites"))


def defaults(inv: Inventory, dns_ready: bool, name: str = "") -> HostForm:
    main = inv.main_cert
    cert = main.npm.id if main is not None and not main.expired() else 0
    clean = name.strip().lower().rstrip(".")
    return HostForm(names=clean if NAME_RE.fullmatch(clean) else "", certificate_id=cert, rewrites=dns_ready)


def split_names(text: str) -> list[str]:
    return [n.strip().lower().rstrip(".") for n in re.split(r"[\s,]+", text) if n.strip()]


@dataclass
class Checked:
    names: tuple[str, ...] = ()
    payload: dict = field(default_factory=dict)
    errors: list[tuple[str, dict]] = field(default_factory=list)
    hints: list[tuple[str, dict]] = field(default_factory=list)
    rewrites: bool = False
    outside: tuple[str, ...] = ()           # names outside DOMAINS (a hint, kept for the result page)

    @property
    def ok(self) -> bool:
        return not self.errors


def not_for_servers(cert) -> bool:
    """A certificate that can be read and is not one for servers (certcheck.for_servers).
    NPM hands out no PEM for its Let's Encrypt certificates: those cannot be looked at and
    pass."""
    if cert.info is None:
        return False
    try:
        first, _ = certcheck.chain_of(cert.npm.certificate_pem, None)
    except Exception:  # noqa: BLE001 - an odd certificate is a problem, never a crash
        return True
    return first is None or not certcheck.for_servers(first)


def eligible_certs(inv: Inventory) -> list:
    """Certificates a new host may use: readable or listed by NPM, valid now, for servers."""
    return sorted((c for c in inv.certs.values()
                   if not c.expired() and (c.info is not None or c.from_npm) and not not_for_servers(c)),
                  key=lambda c: (c.npm.name.lower(), c.npm.id))


def check(form: HostForm, inv: Inventory, *, domains: tuple[str, ...], rewrite_target: str | None,
          dns_ready: bool, access_lists: list[tuple[int, str]] | None) -> Checked:
    out = Checked()
    err = lambda key, **p: out.errors.append((key, p))  # noqa: E731
    names = split_names(form.names)
    if not names:
        err("host.err.no_names")
    elif len(names) > MAX_NAMES:
        err("host.err.too_many", max=MAX_NAMES)
    seen: set[str] = set()
    taken = {d: h.host for h in inv.hosts for d in h.host.domains}
    for n in names[:MAX_NAMES]:
        shown = n[:80]
        if n.startswith("*."):
            err("host.err.wildcard", name=shown)
        elif not NAME_RE.fullmatch(n) or not n.isascii() or n.rsplit(".", 1)[-1].isdigit():
            err("host.err.name", name=shown)        # the last test: no address-like names (192.0.2.1, 1.2)
        elif n in seen:
            err("host.err.duplicate", name=shown)
        elif n in taken:
            err("host.err.taken", name=shown, host=taken[n].id)
        elif rewrite_target and n == rewrite_target:
            err("host.err.target", name=shown)
        elif domains and not any(n == d or n.endswith("." + d) for d in domains):
            out.hints.append(("host.hint.outside", {"name": shown}))
            out.outside += (shown,)
        seen.add(n)

    scheme = form.scheme if form.scheme in SCHEMES else ""
    if not scheme:
        err("host.err.scheme")
    fwd = form.forward_host.strip().lower()
    if ":" in fwd:
        try:
            v6 = ipaddress.ip_address(fwd.strip("[]")).version == 6
        except ValueError:
            v6 = False
        if v6:
            err("host.err.forward_v6")
        else:
            err("host.err.forward", host=form.forward_host[:80])
    elif not _forward_ok(fwd):
        err("host.err.forward", host=form.forward_host[:80])
    port = int(form.forward_port) if re.fullmatch(r"[0-9]{1,5}", form.forward_port) else -1
    if not 1 <= port <= 65535:
        err("host.err.port")

    cert_id = form.certificate_id
    cert = None
    if cert_id:
        cert = inv.certs.get(cert_id)
        if cert is None or cert_id < 0:
            err("host.err.cert_missing")
            cert = None
        elif cert.expired():
            err("host.err.cert_expired", cert=cert.npm.name[:80])
        elif cert.info is None and not cert.from_npm:
            err("host.err.cert_unreadable", cert=cert.npm.name[:80])
        elif not_for_servers(cert):
            err("host.err.cert_not_server", cert=cert.npm.name[:80])
        else:
            for n in names[:MAX_NAMES]:
                if NAME_RE.fullmatch(n) and cert.covers(n) is not True:
                    err("host.err.cert_cover", name=n[:80], cert=cert.npm.name[:80])
    acl = form.access_list_id
    if acl and (acl < 0 or access_lists is None or acl not in {a for a, _ in access_lists}):
        err("host.err.acl")

    with_tls = bool(cert_id) and cert is not None
    out.names = tuple(dict.fromkeys(names[:MAX_NAMES]))
    out.rewrites = form.rewrites and dns_ready and bool(rewrite_target)
    # Never sent: advanced_config and locations (a non-admin may not set the first; NPM
    # stores "" and [] for them). HSTS for subdomains stays off: it would bind every name
    # below a host's name to HTTPS in the browser.
    out.payload = {
        "domain_names": list(out.names), "forward_scheme": scheme or "http", "forward_host": fwd,
        "forward_port": port if 1 <= port <= 65535 else 1,
        "certificate_id": cert_id if with_tls else 0, "ssl_forced": form.ssl_forced and with_tls,
        "http2_support": form.http2 and with_tls, "hsts_enabled": form.hsts and with_tls, "hsts_subdomains": False,
        "block_exploits": form.block_exploits, "allow_websocket_upgrade": form.websocket,
        "caching_enabled": form.caching, "access_list_id": acl if acl > 0 else 0, "enabled": True,
    }
    return out


def mismatch(host: ProxyHost, payload: dict) -> str | None:
    """The first field NPM did not store as sent, or None."""
    want = {
        "domain_names": set(payload["domain_names"]), "forward_scheme": payload["forward_scheme"],
        "forward_host": payload["forward_host"], "forward_port": payload["forward_port"],
        "certificate_id": payload["certificate_id"], "ssl_forced": payload["ssl_forced"],
        "http2_support": payload["http2_support"], "hsts_enabled": payload["hsts_enabled"],
        "block_exploits": payload["block_exploits"], "allow_websocket_upgrade": payload["allow_websocket_upgrade"],
        "caching_enabled": payload["caching_enabled"], "access_list_id": payload["access_list_id"],
        "enabled": True,
    }
    got = {
        "domain_names": set(host.domains), "forward_scheme": host.forward_scheme,
        "forward_host": host.forward_host.lower(), "forward_port": host.forward_port,
        "certificate_id": host.certificate_id, "ssl_forced": host.ssl_forced, "http2_support": host.http2,
        "hsts_enabled": host.hsts, "block_exploits": host.block_exploits,
        "allow_websocket_upgrade": host.websocket, "caching_enabled": host.caching,
        "access_list_id": host.access_list_id, "enabled": host.enabled,
    }
    for key, value in want.items():
        if got[key] != value:
            return key
    if host.advanced_config or host.locations:
        return "advanced_config"
    return None


def host_state(host: ProxyHost) -> dict:
    """What the log keeps of a host (and what an undo compares against)."""
    return {"id": host.id, "domain_names": sorted(host.domains), "forward_scheme": host.forward_scheme,
            "forward_host": host.forward_host.lower(), "forward_port": host.forward_port,
            "certificate_id": host.certificate_id}


@dataclass
class Result:
    ok: bool
    change_id: int
    host_id: int | None = None
    rewrites: list[dnsedit.Outcome] = field(default_factory=list)


def _maybe_sent(exc: ProviderError) -> bool:
    """The POST may have reached NPM and created the host: no usable answer (timeout, not
    JSON, the connection dropped – a dropped connection after sending counts as
    "unreachable" too) or a server error (NPM saves the row before its nginx test and the
    audit log, either of which can fail with 500; source). Not after 4xx: NPM refused."""
    return exc.kind in (TIMEOUT, PROTOCOL, UNREACHABLE) or (exc.kind == HTTP and (exc.status or 0) >= 500)


def _find_lost(npm: NpmClient, names: tuple[str, ...], known: set[int]) -> int | None:
    """After a lost answer: the one host with exactly our names that was not there right
    before the POST (`known`, read under the create lock). The POST is never sent again."""
    try:
        hosts = npm.proxy_hosts()
    except ProviderError:
        return None
    found = [h.id for h in hosts if set(h.domains) == set(names) and h.id not in known]
    return found[0] if len(found) == 1 else None


def _read_back(npm: NpmClient, hid: int, *, adopted: bool, sleep: Callable[[float], None]
               ) -> tuple[ProxyHost | None, ProviderError | None]:
    """Read the new host; one more try after a second if the read fails. A host found after
    a lost answer may still be in NPM's nginx test (the row is saved first, `nginx_online`
    follows; source): it is read again for up to PENDING_WAIT seconds until NPM says."""
    host, error = None, None
    for attempt in range(2):
        try:
            host = npm.proxy_host(hid)
            error = None
            break
        except ProviderError as exc:
            error = exc
            if attempt == 0:
                sleep(1.0)
    if host is not None and adopted:
        for _ in range(PENDING_WAIT):
            if host.nginx_online is not None:
                break
            sleep(1.0)
            try:
                host = npm.proxy_host(hid)
            except ProviderError as exc:
                return host, exc
    return host, error


def _clash(hosts: list[ProxyHost], names: tuple[str, ...]) -> tuple[str, int] | None:
    wanted = set(names)
    return next(((d, h.id) for h in hosts for d in h.domains if d in wanted), None)


def run(engine: Engine, open_npm: Callable[[], NpmClient], open_dns: Callable[[], AdGuard] | None,
        checked: Checked, actor: str, *, rewrite_target: str | None,
        sleep: Callable[[float], None] = time.sleep) -> Result:
    with _LOCK:
        cid = changes.start(engine, kind=changes.HOST_CREATE, subject=checked.names[0], actor=actor,
                            after={k: checked.payload[k] for k in ("domain_names", "forward_scheme", "forward_host",
                                                                     "forward_port", "certificate_id")},
                            params={"outside": list(checked.outside)} if checked.outside else None)
        result = Result(False, cid)
        with open_npm() as npm:
            # read right before the POST, under the lock: a host that appears between the form
            # and now (a second click, NPM's own interface) is known and never taken for ours
            try:
                before = npm.proxy_hosts()
            except ProviderError as exc:
                changes.finish(engine, cid, changes.ERROR, message=f"err.{exc.kind}",
                               params={"system": "npm", "status": exc.status or ""})
                return result
            clash = _clash(before, checked.names)
            if clash is not None:
                changes.finish(engine, cid, changes.ERROR, message="host.msg.taken",
                               params={"name": clash[0], "host": clash[1]})
                return result
            known = {h.id for h in before}
            adopted = False
            try:
                hid = npm.create_proxy_host(checked.payload)
            except ProviderError as exc:
                hid = _find_lost(npm, checked.names, known) if _maybe_sent(exc) else None
                if hid is None:
                    if _maybe_sent(exc):
                        key = "host.msg.lost"
                    elif exc.kind == HTTP and exc.status == 400:
                        key = "host.msg.refused"         # e.g. a name used by a host this user cannot see
                    else:
                        key = f"err.{exc.kind}"
                    changes.finish(engine, cid, changes.ERROR, message=key,
                                   params={"system": "npm", "status": exc.status or "", "error": exc.kind})
                    return result
                adopted = True
            changes.set_npm_id(engine, cid, hid)
            result.host_id = hid
            host, read_error = _read_back(npm, hid, adopted=adopted, sleep=sleep)
            problem = None
            if host is None:
                problem = ("host.msg.unreadable", {"status": read_error.status or "" if read_error else ""})
            else:
                field_ = mismatch(host, checked.payload)
                if host.nginx_online is None:
                    problem = ("host.msg.no_nginx_state", {})       # NPM never said (e.g. still testing)
                elif host.nginx_online is not True:
                    problem = ("host.msg.nginx", {})
                elif field_ is not None:
                    problem = ("host.msg.differs", {"field": field_})
            if problem is not None and adopted:
                # found after a lost answer: maybe not ours, maybe still being configured –
                # never deleted, only reported
                key, params = problem
                changes.finish(engine, cid, changes.ERROR, message="host.msg.adopted_bad",
                               params={**params, "host": hid, "reason": key})
                return result
            if problem is not None:
                key, params = problem
                try:
                    npm.delete_proxy_host(hid)
                    params = {**params, "removed": 1}
                except ProviderError as exc:
                    params = {**params, "removed": 1 if exc.kind == NOT_FOUND else 0}
                changes.finish(engine, cid, changes.ERROR, message=key, params={**params, "host": hid})
                return result
        result.ok = True
        changes.finish(engine, cid, changes.OK, after=host_state(host),
                       params={"host": hid, **({"adopted": 1} if adopted else {})})
    if checked.rewrites and open_dns is not None and rewrite_target:
        for name in checked.names:
            result.rewrites.append(dnsedit.add_for_host(engine, open_dns, name, rewrite_target, actor,
                                                        parent_id=cid))
        summary: dict[str, list[str]] = {}
        for o in result.rewrites:
            summary.setdefault(o.result, []).append(o.name)
        changes.merge_params(engine, cid, {"rewrites": summary})    # for the result page
    return result


# --- undo: delete a host ProxyKeep created --------------------------------------------------

def undo_problem(change: changes.Change, host: ProxyHost | None) -> str | None:
    """Why the host of a logged create may not be deleted (any more), or None. Only while it
    carries exactly the names, forward and certificate ProxyKeep gave it (decided
    2026-12-08): a host somebody changed since is no longer ProxyKeep's to delete."""
    if change.kind != changes.HOST_CREATE or change.status != changes.OK or change.params.get("undone_by"):
        return "revert.err.not_open"
    if change.params.get("adopted"):
        return "revert.err.adopted"
    if host is None:
        return "revert.err.gone"
    if change.after is None or host_state(host) != change.after:
        return "revert.err.host_changed"
    return None


def run_host_undo(engine: Engine, open_npm: Callable[[], NpmClient], change: changes.Change,
                  actor: str) -> dnsedit.Done:
    with _LOCK, open_npm() as npm:
        try:
            host = npm.proxy_host(change.npm_host_id or 0)
        except ProviderError as exc:
            if exc.kind != NOT_FOUND:
                return dnsedit.Done(False, error=f"err.{exc.kind}")
            host = None
        problem = undo_problem(change, host)
        if problem is not None:
            return dnsedit.Done(False, error=problem)
        cid = changes.start(engine, kind=changes.HOST_DELETE, subject=change.subject, actor=actor,
                            before=host_state(host), npm_host_id=host.id, params={"undo_of": change.id})
        try:
            npm.delete_proxy_host(host.id)
        except ProviderError as exc:
            if not _maybe_sent(exc):          # refused: nothing happened
                changes.finish(engine, cid, changes.ERROR, message=f"err.{exc.kind}",
                               params={"system": "npm", "status": exc.status or ""})
                return dnsedit.Done(False, cid)
            # no usable answer: the read below tells whether the host went
        try:
            npm.proxy_host(host.id)
            gone = False
        except ProviderError as exc:
            gone = exc.kind == NOT_FOUND
        if not gone:
            changes.finish(engine, cid, changes.ERROR, message="revert.msg.host_still_there", params={"host": host.id})
            return dnsedit.Done(False, cid)
        changes.finish(engine, cid, changes.OK, params={"host": host.id})
    changes.merge_params(engine, change.id, {"undone_by": cid})
    return dnsedit.Done(True, cid)
