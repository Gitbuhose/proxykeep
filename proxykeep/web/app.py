# SPDX-License-Identifier: GPL-3.0-or-later
"""The web application: first-start setup, sign-in, the read-only pages (overview, proxy
hosts, certificates, DNS comparison), the connection test and the certificate switch
with its history (stage 2).

create_app() does the start-up work right away (database check or migration, admin from
the environment, application secret), so a broken configuration stops the container
before it listens.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from zoneinfo import ZoneInfo

import httpx
from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import HTTPConnection

from proxykeep import (
    __version__,
    certactions,
    certcheck,
    certs,
    changes,
    dnscheck,
    dnsedit,
    hostcreate,
    inventory,
    runs,
    sshdeliver,
    sshpush,
    sshsetup,
    sshtargets,
    switch,
    tlsprobe,
    transport,
    upload,
)
from proxykeep.acme import account as acme_account
from proxykeep.acme import jws, keystore, rollout
from proxykeep.acme import orders as acme_orders
from proxykeep.acme.account import store as acme_store
from proxykeep.acme.client import dns_name
from proxykeep.acme.keystore import KeyStoreError
from proxykeep.acme.worker import ABANDONED, Worker, ends_soon, standstill, successor_there
from proxykeep.acme.worker import missing as acme_missing
from proxykeep.agents import deliver
from proxykeep.agents import setup as agent_setup
from proxykeep.agents import targets as agent_targets
from proxykeep.agents.server import AgentPort
from proxykeep.config import EAB_KID_RE, USER_RE, ConfigError, Settings, agent_address_ok
from proxykeep.db import migrate
from proxykeep.db.engine import make_engine
from proxykeep.providers import READ_TIMEOUT, WRITE_TIMEOUT, Check, ProviderError, txt
from proxykeep.providers import npm as npm_provider
from proxykeep.providers.dns import adguard as adguard_provider
from proxykeep.resolver import Resolver
from proxykeep.secret import Secret
from proxykeep.web import auth
from proxykeep.web.i18n import LANGS, Translator, pick_lang
from proxykeep.web.security import BodyLimit, SecurityHeaders, same_origin
from proxykeep.web.theme import DARK, THEMES, pick_theme

log = logging.getLogger("proxykeep.web")

SESSION_COOKIE = "pk_session"
PRE_COOKIE = "pk_pre"
LANG_COOKIE = "pk_lang"
THEME_COOKIE = "pk_theme"
REFRESH_AFTER = 300          # re-issue the session cookie at most every 5 minutes
# The upload form: four fields of at most 64 KiB, URL-encoded (a few characters grow to
# three). Anything bigger is refused before it is read.
UPLOAD_MAX_BODY = 512 * 1024
TRIAL_TIMEOUT = httpx.Timeout(10.0, connect=5.0)     # about a dozen calls while the browser waits
FORM_MAX_BODY = 64 * 1024        # every other form: a few short fields
BODY_TIMEOUT = 15.0              # seconds for a whole request body (an upload in the LAN takes milliseconds)
BODY_SLOTS = 64                  # bodies still incomplete after 1 s, read at the same time (no signed session)
UPLOAD_FIELDS = ("csrf_token", "name", "certificate", "chain", "key")
ID_RE = re.compile(r"[1-9][0-9]{0,9}")
PUSH_FIELDS = ("csrf_token", "certificate", "chain", "key")
SSH_BOX_RE = re.compile(r"ssh_([1-9][0-9]{0,8})")
AGENT_BOX_RE = re.compile(r"agent_([1-9][0-9]{0,8})")
DATE_PARAMS = {"date", "current", "until"}
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}([+-]\d{2}:\d{2})?$")


@dataclass
class State:
    settings: Settings
    engine: Engine
    signer: auth.SessionSigner
    csrf: auth.CsrfTokens
    throttle: auth.Throttle
    translator: Translator
    setup_code: str | None
    tokens: npm_provider.TokenCache
    resolver: Resolver
    trust: certcheck.TrustStore
    spawn: Callable[[Callable[[], object]], None]
    probe: Callable[[str, int, str], str] | None
    sleep: Callable[[float], None]
    worker: Worker
    agents: AgentPort
    npm_transport: httpx.BaseTransport | None = None
    dns_transport: httpx.BaseTransport | None = None
    acme_transport: httpx.BaseTransport | None = None
    txt_transport: httpx.BaseTransport | None = None
    dns_trial: threading.Lock = field(default_factory=threading.Lock)     # one at a time
    account_work: threading.Lock = field(default_factory=threading.Lock)  # the same for the ACME account
    scan: Callable[[str, int], sshpush.Scanned | None] = sshpush.scan_host_key
    push: Callable[[sshpush.Target, sshpush.ClientKey, Secret], sshpush.Outcome] = sshpush.push


@dataclass(frozen=True)
class Ticked:
    """The targets ticked in a form."""
    ssh: frozenset[int] = frozenset()
    agents: frozenset[int] = frozenset()

    def __bool__(self) -> bool:
        return bool(self.ssh or self.agents)


@dataclass(frozen=True)
class Plan:
    """Where a certificate goes besides NPM, with what is needed for it."""
    ssh: list[sshtargets.Row] = field(default_factory=list)
    client: sshpush.ClientKey | None = None
    agents: list[agent_targets.Row] = field(default_factory=list)
    payload: Secret | None = None

    def __bool__(self) -> bool:
        return bool(self.ssh or self.agents)


async def small_form(request: Request) -> dict[str, str]:
    """The fields of a form with many of them; each handler cuts what it uses."""
    return {k: v for k, v in (await request.form()).items() if isinstance(v, str)}


SMALL_FORM = Depends(small_form)


def static_url(static_dir: Path, name: str) -> str:
    """The address of an own static file with the version and a fingerprint of its content.
    Without them a browser went on using the stylesheet of the previous release after an
    update (seen from 0.3.0rc1 to rc3) until a forced reload. The version alone is not
    enough: images built from `main` share it."""
    digest = hashlib.sha256((static_dir / name).read_bytes()).hexdigest()[:12]
    return f"/static/{name}?v={__version__}-{digest}"


def _spawn_thread(work: Callable[[], object]) -> None:
    """Runs go on in the background: the browser gets the run page at once and the run
    does not depend on the request (a proxy or browser timeout cannot cut it off)."""
    threading.Thread(target=work, name="proxykeep-run", daemon=True).start()


def _startup(settings: Settings, engine: Engine | None) -> tuple[Engine, str | None]:
    if engine is None:
        engine = make_engine(settings.database_url, settings.database_password)
    applied = migrate.ensure(engine, settings.db_migrate)
    if applied:
        log.info("database schema now at version %d", applied[-1])
    result = auth.sync_env_admin(engine, settings.admin_user, settings.admin_password_hash)
    if result in ("created", "updated"):
        log.info("admin account %r %s from ADMIN_PASSWORD_HASH", settings.admin_user, result)
    if result:
        with engine.connect() as conn:
            others = auth.other_accounts(conn, settings.admin_user)
        if others:
            log.warning("ADMIN_PASSWORD_HASH is set for %r, but these accounts can still sign in: %s "
                        "(remove them from the database if they are no longer wanted)",
                        settings.admin_user, ", ".join(others))
    left = sshdeliver.close_stale(engine)
    if left:
        log.warning("%d push(es) to SSH targets older than any push can take were closed (their process "
                    "ended); open targets are marked 'not delivered' or 'interrupted'", left)
    with engine.connect() as conn:
        need_setup = not auth.has_account(conn)
    code = None
    if need_setup:
        code = auth.new_setup_code()
        log.warning("no admin account yet: open /setup in the browser and enter the setup code %s", code)
    return engine, code


def throttle_address(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 4:
        return str(addr)
    if addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))



class _App(FastAPI):
    """FastAPI with SecurityHeaders around Starlette's complete middleware stack, so that
    the 500 of ServerErrorMiddleware (outside every added middleware) gets the headers too."""

    def build_middleware_stack(self):
        return SecurityHeaders(super().build_middleware_stack())

def create_app(settings: Settings, engine: Engine | None = None, *,
               npm_transport: httpx.BaseTransport | None = None,
               dns_transport: httpx.BaseTransport | None = None, resolver: Resolver | None = None,
               trust: certcheck.TrustStore | None = None, spawn: Callable | None = None,
               probe: Callable[[str, int, str], str] | None = None,
               sleep: Callable[[float], None] | None = None,
               scan: Callable[[str, int], sshpush.Scanned | None] | None = None,
               push: Callable[[sshpush.Target, sshpush.ClientKey, Secret], sshpush.Outcome] | None = None,
               acme_transport: httpx.BaseTransport | None = None, txt_transport: httpx.BaseTransport | None = None,
               clock: Callable[[], datetime] | None = None) -> FastAPI:
    engine, code = _startup(settings, engine)
    secret = auth.load_app_secret(settings.app_secret, settings.data_dir)
    if trust is None:
        trust = certcheck.load_trust(settings.extra_ca_file)
        log.info("chain check trusts %d system CAs and %d from EXTRA_CA_FILE", trust.system, trust.extra)
    tokens = npm_provider.TokenCache()
    worker = Worker(settings, engine, trust=trust, acme_transport=acme_transport, txt_transport=txt_transport,
                    clock=clock, load=lambda: inventory.load(settings, tokens=tokens, npm_transport=npm_transport,
                                                             with_dns=False),
                    tools=rollout.Tools(open_npm=lambda: open_npm(), runner=lambda: runner(),
                                        push=lambda *args: state.push(*args)))
    state = State(
        settings=settings, engine=engine,
        signer=auth.SessionSigner(auth.derive_key(secret, "session"), settings.session_idle_hours * 3600,
                                  settings.session_max_days * 86400),
        csrf=auth.CsrfTokens(auth.derive_key(secret, "csrf")),
        throttle=auth.Throttle(), translator=Translator(), setup_code=code,
        tokens=tokens, resolver=resolver or Resolver(),
        trust=trust, spawn=spawn or _spawn_thread, probe=probe or tlsprobe.served_sha256, sleep=sleep or time.sleep,
        worker=worker, agents=AgentPort(settings, engine), npm_transport=npm_transport, dns_transport=dns_transport,
        acme_transport=acme_transport, txt_transport=txt_transport, scan=scan or sshpush.scan_host_key,
        push=push or sshpush.push)
    zone, agent_version = ZoneInfo(settings.tz), agent_setup.agent_version()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # before the worker starts: nobody may be writing a parcel then
        await run_in_threadpool(lambda: deliver.sweep(engine, state.agents.vault, start=True))
        if settings.acme_configured:
            worker.start()
        await run_in_threadpool(state.agents.start_if_needed)
        yield
        await run_in_threadpool(state.agents.stop)
        await run_in_threadpool(worker.stop)
        engine.dispose()

    app = _App(title="ProxyKeep", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
               lifespan=lifespan)
    app.state.pk = state

    def signed_session(scope) -> bool:
        """A validly signed, unexpired session cookie (no database look-up): only then may a
        body be bigger than a plain form, and only then does a slow body need no place."""
        return state.signer.load(HTTPConnection(scope).cookies.get(SESSION_COOKIE)) is not None

    # before any route or form parsing (the upload route reads its body itself and gives its
    # own message up to UPLOAD_MAX_BODY; twice that is refused here, and without a signed
    # session everything above FORM_MAX_BODY). Only TrustedHostMiddleware, Starlette's
    # ServerErrorMiddleware and SecurityHeaders (see _App) sit outside it.
    app.add_middleware(BodyLimit, default=FORM_MAX_BODY, per_path={"/certificates/upload": 2 * UPLOAD_MAX_BODY,
                                                                "/targets/push": 2 * UPLOAD_MAX_BODY},
                       timeout=BODY_TIMEOUT, slots=BODY_SLOTS, signed=signed_session)
    if settings.allowed_hosts:
        # against DNS rebinding: a foreign name pointed at ProxyKeep's address gets 400. Loopback and
        # LISTEN_HOST stay allowed for the health check.
        # Starlette compares IPv6 hosts with their brackets ("[::1]", measured)
        names = [*settings.allowed_hosts, "127.0.0.1", "localhost", "::1", settings.listen_host]
        names = [f"[{n}]" if ":" in n else n for n in names]
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=names, www_redirect=False)
    static_dir = resources.files("proxykeep.web") / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    templates = Jinja2Templates(directory=str(resources.files("proxykeep.web") / "templates"))
    # read once at start-up: the files are part of the package and change only with an update
    static_urls = {n: static_url(Path(str(static_dir)), n) for n in ("logo.svg", "proxykeep.css", "proxykeep.js")}
    templates.env.globals["static_url"] = static_urls.__getitem__

    # --- helpers ---------------------------------------------------------------------------

    def lang_of(request: Request) -> str:
        return pick_lang(request.cookies.get(LANG_COOKIE), request.headers.get("accept-language"))

    def theme_of(request: Request) -> str:
        return pick_theme(request.cookies.get(THEME_COOKIE))

    def secure_cookie(request: Request) -> bool:
        mode = settings.cookie_secure
        return mode == "true" or (mode == "auto" and request.url.scheme == "https")

    def set_cookie(request: Request, response: Response, name: str, value: str, max_age: int | None) -> None:
        response.set_cookie(name, value, max_age=max_age, httponly=True, samesite="strict",
                            secure=secure_cookie(request), path="/")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def brake_key(ip: str) -> str:
        """The address the sign-in brake counts: an IPv6 address by its /64, since one device
        usually holds a whole /64 and could take a fresh address for every attempt."""
        return f"ip:{throttle_address(ip)}"

    def current(request: Request) -> tuple[auth.Session, auth.Account] | None:
        s = state.signer.load(request.cookies.get(SESSION_COOKIE))
        if s is None:
            return None
        with engine.connect() as conn:
            acc = auth.get_account(conn, s.user)
        if acc is None or acc.generation != s.generation:
            return None
        return s, acc

    def pre_nonce(request: Request) -> tuple[str, bool]:
        nonce = request.cookies.get(PRE_COOKIE) or ""
        if len(nonce) == 32 and all(c in "0123456789abcdef" for c in nonce):
            return nonce, False
        return secrets.token_hex(16), True

    def render(request: Request, name: str, ctx: dict, *, status: int = 200,
               sess: tuple[auth.Session, auth.Account] | None = None, pre: tuple[str, bool] | None = None,
               ) -> HTMLResponse:
        lang = lang_of(request)

        def t(key: str, **params) -> str:
            return state.translator.t(lang, key, **params)

        def csrf_for(form: str) -> str:
            if sess is not None:
                return state.csrf.make(auth.session_binding(sess[0]), form)
            if pre is not None:
                return state.csrf.make(f"p:{pre[0]}", form)
            return ""

        def fmt_date(value: datetime | None) -> str:
            if value is None:
                return ""
            return value.astimezone(zone).strftime("%d.%m.%Y" if lang == "de" else "%Y-%m-%d")

        def fmt_time(epoch: float | None) -> str:
            if epoch is None:
                return ""
            return datetime.fromtimestamp(epoch, UTC).astimezone(zone).strftime("%H:%M:%S")

        def err_text(exc) -> str:
            return t("area." + ("npm" if exc.system == "npm" else "dns")) + ": " + t(f"err.{exc.kind}",
                                                                                     status=exc.status or "")

        def tr_params(params: dict) -> dict:
            """Dates (also as ISO text, as stored in a log row's JSON, for the date
            parameters only) in the reader's format."""
            out = {}
            for k, v in params.items():
                if k in DATE_PARAMS and isinstance(v, str) and ISO_RE.match(v):
                    try:
                        v = datetime.fromisoformat(v)
                    except ValueError:
                        pass
                out[k] = fmt_date(v) if isinstance(v, datetime) else v
            return out

        def fmt_dt(value: datetime | None) -> str:
            """A database time (naive UTC) or an aware one, as date and time in TZ."""
            if value is None:
                return ""
            if value.tzinfo is None:
                value = value.replace(tzinfo=UTC)
            return value.astimezone(zone).strftime("%d.%m.%Y %H:%M:%S" if lang == "de" else "%Y-%m-%d %H:%M:%S")

        def field_params(params: dict) -> dict:
            """The name of a field of an agent's set-up (agents/setup.py) in the reader's language."""
            return {k: t(f"agents.field.{v}") if k == "field" else v for k, v in params.items()}

        theme = theme_of(request)
        base = {"field_params": field_params, "t": t, "lang": lang, "fmt_dt": fmt_dt, "langs": LANGS,
                "theme": theme, "themes": THEMES,
                "dark": theme in DARK, "csrf_for": csrf_for, "version": __version__,
                "user": sess[1].name if sess else None, "path": request.url.path,
                "min_password": auth.MIN_PASSWORD, "fmt_date": fmt_date, "fmt_time": fmt_time,
                "err_text": err_text, "tr_params": tr_params, "light": certs.light,
                "levels": dnscheck.CATEGORIES, "acme": settings.acme_directory is not None, "now": datetime.now(UTC)}
        response = templates.TemplateResponse(request, name, {**base, **ctx}, status_code=status)
        if pre is not None and pre[1]:
            set_cookie(request, response, PRE_COOKIE, pre[0], 3600)
        if sess is not None:
            refresh(request, response, sess[0])
        return response

    def refresh(request: Request, response: Response, s: auth.Session) -> None:
        now = int(time.time())
        if now - s.seen >= REFRESH_AFTER:
            fresh = auth.Session(s.user, s.generation, s.issued, now)
            set_cookie(request, response, SESSION_COOKIE, state.signer.dump(fresh), state.signer.max)

    def forbidden(request: Request) -> PlainTextResponse:
        return PlainTextResponse(state.translator.t(lang_of(request), "error.forbidden"), status_code=403)

    def redirect(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    def start_session(request: Request, response: Response, acc: auth.Account) -> None:
        now = int(time.time())
        s = auth.Session(acc.name, acc.generation, now, now)
        set_cookie(request, response, SESSION_COOKIE, state.signer.dump(s), state.signer.max)
        response.delete_cookie(PRE_COOKIE, path="/")

    def has_account() -> bool:
        with engine.connect() as conn:
            return auth.has_account(conn)

    tls_info = None
    if settings.tls_enabled:
        try:
            tls_info = transport.check_tls_files(settings.tls_cert_file, settings.tls_key_file)
        except ConfigError:
            pass        # `serve` refuses such a pair before the app runs; tests use placeholder paths

    def summary() -> dict:
        backend = engine.dialect.name
        have, want = migrate.status(engine)
        return {
            "npm_url": settings.npm_url, "npm_user": settings.npm_user, "npm_configured": settings.npm_configured,
            "dns_provider": settings.dns_provider, "adguard_url": settings.adguard_url,
            "adguard_user": settings.adguard_user, "adguard_configured": settings.adguard_configured,
            "domains": settings.domains, "rewrite_target": settings.rewrite_target,
            "db_backend": "MySQL" if backend == "mysql" else "SQLite", "schema": have, "schema_latest": want,
            "probe": settings.probe_target, "trust_system": state.trust.system, "trust_extra": state.trust.extra,
            "tls": settings.tls_enabled, "cookie_secure": settings.cookie_secure, "tls_info": tls_info,
            "transport": [h for h in [transport.certificate_hint(tls_info)] if h] + transport.hints(settings),
            "ssh_key_file": settings.ssh_key_file, "ssh": client_key(), "ssh_source": settings.ssh_source,
            "acme": ca_name(settings.acme_directory) if settings.acme_directory else None,
            "agent_port": settings.agent_port, "agents_on": state.agents.running, "agents_error": state.agents.error,
        }

    def client_key() -> tuple[sshpush.ClientKey | None, str | None]:
        """The SSH client key (read on every call: the file may be added while running) and
        the reason it cannot be used."""
        try:
            return sshpush.load_client_key(settings.ssh_key_file), None
        except sshpush.ClientKeyError as exc:
            return None, exc.code

    def transport_findings() -> list[inventory.Finding]:
        """Unprotected connections and the own certificate; assumptions (info) stay on the connection page."""
        found = [h for h in [transport.certificate_hint(tls_info)] if h]
        found += [h for h in transport.hints(settings) if h.level != "info"]
        return [inventory.Finding(h.level, h.key, h.params, "/connection#transport") for h in found]

    # --- routes ----------------------------------------------------------------------------

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> PlainTextResponse:
        return PlainTextResponse("ok")

    def load(with_dns: bool = True) -> inventory.Inventory:
        return inventory.load(settings, tokens=state.tokens, npm_transport=state.npm_transport,
                              dns_transport=state.dns_transport, with_dns=with_dns)

    def cached_comparison(inv: inventory.Inventory) -> dnscheck.Comparison | None:
        """Comparison from the rewrite chains plus whatever the DNS page already resolved
        (cache only: these pages never wait for DNS)."""
        if not (inv.npm_ok and inv.dns_ok):
            return None
        return dnscheck.compare(inv.proxy_hosts, inv.rewrites, settings.rewrite_target,
                                resolve=state.resolver.peek)

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login" if has_account() else "/setup")
        inv = load()
        cmp = cached_comparison(inv)
        found = (run_findings() + action_findings() + agent_findings() + order_findings(inv)
                 + inventory.findings(inv, cmp)
                 + transport_findings())
        with engine.connect() as conn:
            targets, agents = sshtargets.all_rows(conn), agent_targets.all_rows(conn)
        return render(request, "overview.html", {"inv": inv, "cmp": cmp, "findings": found,
                                                 "targets": [*targets, *agents], "agents": agents,
                                                 "dns_provider": settings.dns_provider,
                                                 "domains": settings.domains,
                                                 "rewrite_target": settings.rewrite_target}, sess=sess)

    @app.get("/hosts", response_class=HTMLResponse)
    def hosts_page(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        inv = load()
        cmp = cached_comparison(inv)
        change = rewrites = None
        cid = as_id(request.query_params.get("change"))
        if cid is not None:
            with engine.connect() as conn:
                change = changes.get(conn, cid)
                if change is not None and change.kind != changes.HOST_CREATE:
                    change = None                    # only a host's result has a box here
                rewrites = changes.children(conn, cid) if change else None
        return render(request, "hosts.html", {"inv": inv, "dns": cmp.by_domain() if cmp else {},
                                              "change": change, "change_rewrites": rewrites or [],
                                              "target": settings.rewrite_target}, sess=sess)

    def dns_ready() -> bool:
        return settings.adguard_configured and bool(settings.rewrite_target)

    def open_dns() -> adguard_provider.AdGuard:
        return adguard_provider.AdGuard(settings.adguard_url, settings.adguard_user, settings.adguard_password,
                                        verify=settings.adguard_verify, transport=state.dns_transport)

    def read_access_lists() -> list[tuple[int, str]] | None:
        """The access lists this NPM user may read; None without the right or on any error
        (the form then leaves the field out)."""
        if not settings.npm_configured:
            return None
        try:
            with npm_provider.NpmClient(settings.npm_url, settings.npm_user, settings.npm_password,
                                        verify=settings.npm_verify, timeout=READ_TIMEOUT,
                                        transport=state.npm_transport, tokens=state.tokens) as npm:
                return npm.access_lists()
        except ProviderError:
            return None

    def host_new_view(request: Request, sess, form: hostcreate.HostForm, inv: inventory.Inventory, *,
                      checked: hostcreate.Checked | None = None, acls=None, error: str | None = None,
                      change: changes.Change | None = None, status: int = 200) -> HTMLResponse:
        return render(request, "host_new.html", {
            "inv": inv, "form": form, "certs": hostcreate.eligible_certs(inv), "acls": acls,
            "checked": checked, "error": error, "change": change, "dns_ready": dns_ready(),
            "target": settings.rewrite_target, "dns_provider": settings.dns_provider}, sess=sess, status=status)

    @app.get("/hosts/new", response_class=HTMLResponse)
    def host_new(request: Request, name: str = ""):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        inv = load(with_dns=False)
        error = None if inv.npm_ok else "upload.err.npm"
        return host_new_view(request, sess, hostcreate.defaults(inv, dns_ready(), name[:300]), inv,
                             acls=read_access_lists() if inv.npm_ok else None, error=error)

    @app.post("/hosts/new", response_class=HTMLResponse)
    def host_new_post(request: Request, csrf_token: str = Form(""), names: str = Form(""), scheme: str = Form(""),
                      forward_host: str = Form(""), forward_port: str = Form(""), certificate_id: str = Form("0"),
                      access_list_id: str = Form("0"), ssl_forced: str = Form(""), http2: str = Form(""),
                      hsts: str = Form(""), block_exploits: str = Form(""), websocket: str = Form(""),
                      caching: str = Form(""), rewrites: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), "/hosts/new", csrf_token):
            return forbidden(request)
        form = hostcreate.form_from({
            "names": names, "scheme": scheme, "forward_host": forward_host, "forward_port": forward_port,
            "certificate_id": certificate_id, "access_list_id": access_list_id, "ssl_forced": ssl_forced,
            "http2": http2, "hsts": hsts, "block_exploits": block_exploits, "websocket": websocket,
            "caching": caching, "rewrites": rewrites})
        inv = load(with_dns=False)
        if not settings.npm_configured or not inv.npm_ok:
            return host_new_view(request, sess, form, inv, error="upload.err.npm", status=502)
        acls = read_access_lists()
        checked = hostcreate.check(form, inv, domains=settings.domains, rewrite_target=settings.rewrite_target,
                                   dns_ready=dns_ready(), access_lists=acls)
        if not checked.ok:
            return host_new_view(request, sess, form, inv, checked=checked, acls=acls, status=400)
        result = hostcreate.run(engine, open_npm, open_dns if dns_ready() else None, checked, sess[1].name,
                                rewrite_target=settings.rewrite_target, sleep=state.sleep)
        if not result.ok:
            with engine.connect() as conn:
                change = changes.get(conn, result.change_id)
            return host_new_view(request, sess, form, inv, checked=checked, acls=acls, change=change, status=502)
        return redirect(f"/hosts?change={result.change_id}")

    @app.get("/certificates", response_class=HTMLResponse)
    def certificates_page(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        action = None
        aid = as_id(request.query_params.get("action"))
        if aid is not None:
            with engine.connect() as conn:
                action = certactions.get(conn, aid)
        return certificates_view(request, sess, action=action)

    def certificates_view(request: Request, sess, *, action=None, form: dict | None = None,
                          checked: upload.Checked | None = None, error: str | None = None,
                          ticked: Ticked | None = None, status: int = 200) -> HTMLResponse:
        inv = load(with_dns=False)
        deletable = {cid: upload.delete_problem(v, inv.main_cert_id) is None for cid, v in inv.certs.items()}
        pushed, offered = None, []
        if action is not None and getattr(action, "kind", None) == certactions.UPLOAD:
            sshdeliver.close_stale(engine)
            with engine.connect() as conn:
                pushed = sshdeliver.for_upload(conn, action.id)
                offered = deliver.for_upload(conn, action.id)
        return render(request, "certificates.html", {
            "inv": inv, "deletable": deletable, "action": action, "form": form or {}, "checked": checked,
            "error": error, "open_upload": form is not None, "pushed": pushed, "offered": offered,
            **boxes(ticked)},
            sess=sess, status=status)

    async def read_upload_form(request: Request, fields: tuple[str, ...] = UPLOAD_FIELDS) -> dict[str, str] | Response:
        """A form with a private key (upload, push to SSH targets), read by hand instead of
        through Form(): only URL-encoded bodies (Starlette may write multipart file parts to a
        temporary file), at most UPLOAD_MAX_BODY bytes, parsed in memory, each field once.
        Besides `fields`, boxes `ssh_<target id>` and `agent_<target id>`."""
        lang = lang_of(request)
        ctype = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            return PlainTextResponse(state.translator.t(lang, "error.form_type"), status_code=415)
        try:
            declared = int(request.headers.get("content-length") or "0")
        except ValueError:
            declared = UPLOAD_MAX_BODY + 1
        too_big = PlainTextResponse(state.translator.t(lang, "error.too_large"), status_code=413)
        if declared > UPLOAD_MAX_BODY:
            return too_big
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > UPLOAD_MAX_BODY:
                return too_big
        try:
            pairs = parse_qsl(bytes(body).decode("utf-8"), keep_blank_values=True, strict_parsing=False,
                              max_num_fields=len(fields) + sshtargets.MAX_TARGETS + agent_targets.MAX_TARGETS + 1)
        except (UnicodeDecodeError, ValueError):
            pairs = None
        names = [k for k, _ in pairs] if pairs is not None else []
        extra = {n for n in names if SSH_BOX_RE.fullmatch(n) or AGENT_BOX_RE.fullmatch(n)}   # see max_num_fields
        if pairs is None or len(set(names)) != len(names) or set(names) - set(fields) - extra:
            return PlainTextResponse(state.translator.t(lang, "error.invalid_form"), status_code=400)
        return dict(pairs)

    @app.post("/certificates/upload", response_class=HTMLResponse)
    async def upload_post(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request):
            return forbidden(request)
        data = await read_upload_form(request)
        if isinstance(data, Response):
            return data
        key = Secret(data.pop("key", ""))
        if not state.csrf.check(auth.session_binding(sess[0]), "/certificates/upload", data.get("csrf_token", "")):
            return forbidden(request)
        return await run_in_threadpool(upload_work, request, sess, data, key)

    def open_npm() -> npm_provider.NpmClient:
        return npm_provider.NpmClient(settings.npm_url, settings.npm_user, settings.npm_password,
                                      verify=settings.npm_verify, timeout=WRITE_TIMEOUT,
                                      transport=state.npm_transport, tokens=state.tokens)

    def upload_work(request: Request, sess, data: dict[str, str], key: Secret) -> Response:
        name = upload.clean_name(data.get("name", ""))
        form = {"name": "" if upload.name_shows_pem(name) else name[:upload.MAX_NAME * 2],
                "certificate": upload.public_text(data.get("certificate", "")[:upload.MAX_FIELD]),
                "chain": upload.public_text(data.get("chain", "")[:upload.MAX_FIELD])}
        if not settings.npm_configured:
            return certificates_view(request, sess, form=form, error="upload.err.npm", status=400)
        inv = load(with_dns=False)
        if not inv.npm_ok:
            return certificates_view(request, sess, form=form, error="upload.err.npm", status=502)
        ticked = ticked_ids(data)
        checked = upload.check(data.get("name", ""), data.get("certificate", ""), data.get("chain", ""), key,
                               state.trust, inv)
        plan = send_plan(checked, ticked)
        if not checked.ok:
            return certificates_view(request, sess, form=form, checked=checked, ticked=ticked, status=400)
        result = upload.run(engine, open_npm, checked, sess[1].name, known=set(inv.certs))
        if not result.ok:
            with engine.connect() as conn:
                action = certactions.get(conn, result.action_id)
            return certificates_view(request, sess, form=form, checked=checked, action=action, ticked=ticked,
                                     status=502)
        send(checked, plan, sess[1].name, cert_action_id=result.action_id)
        if inv.main_cert_id is not None:
            return redirect(f"/switch?from={inv.main_cert_id}&to={result.npm_id}&upload={result.action_id}")
        return redirect(f"/certificates?action={result.action_id}")

    @app.post("/certificates/{cert_id}/delete", response_class=HTMLResponse)
    def delete_post(request: Request, cert_id: int, csrf_token: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]),
                                                            f"/certificates/{cert_id}/delete", csrf_token):
            return forbidden(request)
        if as_id(cert_id) is None:
            return PlainTextResponse(state.translator.t(lang_of(request), "error.not_found"), status_code=404)
        inv = load(with_dns=False)                    # the live state decides, not the page
        if not inv.npm_ok:
            return certificates_view(request, sess, error="upload.err.npm", status=502)
        view = inv.certs.get(cert_id)
        problem = upload.delete_problem(view, inv.main_cert_id)
        if problem:
            return certificates_view(request, sess, error=problem, status=409)
        result = upload.delete(engine, open_npm, view, sess[1].name)
        return redirect(f"/certificates?action={result.action_id}")

    @app.get("/dns", response_class=HTMLResponse)
    def dns_page(request: Request, fresh: str = ""):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if fresh == "1":
            state.resolver.clear()
            return redirect("/dns")          # a reload of the page must not clear it again
        inv = load()
        cmp = result = None
        if inv.npm_ok and inv.dns_ok:
            names = [settings.rewrite_target] if settings.rewrite_target else []     # NPM's address first
            names += [d for h in inv.proxy_hosts for d in h.domains]
            result = state.resolver.resolve(names)
            cmp = dnscheck.compare(inv.proxy_hosts, inv.rewrites, settings.rewrite_target, resolve=result.get)
        return render(request, "dns.html", {"inv": inv, "cmp": cmp, "res": result,
                                            "target": settings.rewrite_target,
                                            "dns_provider": settings.dns_provider,
                                            "change": change_from(request), "edit": dns_ready()}, sess=sess)

    def change_from(request: Request) -> changes.Change | None:
        cid = as_id(request.query_params.get("change"))
        if cid is None:
            return None
        with engine.connect() as conn:
            return changes.get(conn, cid)

    def confirm_view(request: Request, sess, *, title: str, action: str, hidden: dict, plan=None,
                     error: str | None = None, host=None, host_problem: str | None = None, children=(),
                     change=None, status: int = 200) -> HTMLResponse:
        return render(request, "change_confirm.html", {
            "title_key": title, "action": action, "hidden": hidden, "plan": plan, "error": error,
            "host": host, "host_problem": host_problem, "children": children, "change": change,
            "target": settings.rewrite_target}, sess=sess, status=status)

    @app.get("/dns/rewrite", response_class=HTMLResponse)
    def rewrite_confirm(request: Request, op: str = "", domain: str = "", answer: str = ""):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        op, domain, answer = op[:10], domain[:253], answer[:253]
        if not dns_ready():
            return confirm_view(request, sess, title="dnsedit.title", action="", hidden={},
                                error="host.rewrites_off", status=400)
        inv = load()
        if not (inv.npm_ok and inv.dns_ok):
            return confirm_view(request, sess, title="dnsedit.title", action="", hidden={},
                                error="dnsedit.err.sources", status=502)
        p = dnsedit.plan(op, domain, answer, inv.rewrites, inv.proxy_hosts, settings.rewrite_target,
                         resolve=state.resolver.peek)
        if isinstance(p, str):
            return confirm_view(request, sess, title="dnsedit.title", action="", hidden={}, error=p, status=409)
        return confirm_view(request, sess, title=f"dnsedit.op.{p.op}", action="/dns/rewrite", plan=p,
                            hidden={"op": op, "domain": domain, "answer": answer, "expect": dnsedit.fingerprint(p)})

    @app.post("/dns/rewrite", response_class=HTMLResponse)
    def rewrite_post(request: Request, csrf_token: str = Form(""), op: str = Form(""), domain: str = Form(""),
                     answer: str = Form(""), expect: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), "/dns/rewrite", csrf_token):
            return forbidden(request)
        if not dns_ready():
            return confirm_view(request, sess, title="dnsedit.title", action="", hidden={},
                                error="host.rewrites_off", status=400)
        inv = load(with_dns=False)
        if not inv.npm_ok:
            return confirm_view(request, sess, title="dnsedit.title", action="", hidden={},
                                error="dnsedit.err.sources", status=502)
        done = dnsedit.run_plan(engine, open_dns, op[:10], domain[:253], answer[:253], inv.proxy_hosts,
                                settings.rewrite_target, sess[1].name, expect=expect[:64],
                                resolve=state.resolver.peek)
        if done.change_id is None:
            return confirm_view(request, sess, title="dnsedit.title", action="", hidden={},
                                error=done.error or "dnsedit.err.changed", status=409)
        return redirect(f"/dns?change={done.change_id}")

    def undo_view(request: Request, sess, change: changes.Change, *, error: str | None = None,
                  status: int = 200) -> HTMLResponse:
        hidden = {}
        action = f"/changes/{change.id}/undo"
        if change.kind == changes.HOST_CREATE:
            host = problem = None
            try:
                with npm_provider.NpmClient(settings.npm_url, settings.npm_user, settings.npm_password,
                                            verify=settings.npm_verify, timeout=READ_TIMEOUT,
                                            transport=state.npm_transport, tokens=state.tokens) as npm:
                    host = npm.proxy_host(change.npm_host_id or 0)
            except ProviderError as exc:
                if exc.kind != "not_found":
                    problem = f"err.{exc.kind}"
            problem = problem or hostcreate.undo_problem(change, host)
            children = []
            if dns_ready():
                with engine.connect() as conn:
                    kids = [k for k in changes.children(conn, change.id) if k.kind == changes.REWRITE_ADD]
                rewrites = None
                try:
                    with open_dns() as dns:
                        rewrites = dns.list()
                except ProviderError:
                    pass
                for k in kids:
                    kp = dnsedit.undo_plan(k, rewrites) if rewrites is not None else "dnsedit.err.sources"
                    children.append((k, kp, dnsedit.fingerprint(kp) if not isinstance(kp, str) else ""))
            return confirm_view(request, sess, title="revert.title.host_create", action=action if not problem else "",
                                hidden=hidden, host=change.after, host_problem=problem, children=children,
                                change=change, error=error, status=status)
        if not dns_ready():
            return confirm_view(request, sess, title="revert.title", action="", hidden={}, error="host.rewrites_off",
                                change=change, status=400)
        try:
            with open_dns() as dns:
                p = dnsedit.undo_plan(change, dns.list())
        except ProviderError as exc:
            p = f"err.{exc.kind}"
        if isinstance(p, str):
            return confirm_view(request, sess, title="revert.title", action="", hidden={}, error=p, change=change,
                                status=409)
        return confirm_view(request, sess, title="revert.title", action=action, plan=p, change=change, error=error,
                            hidden={"expect": dnsedit.fingerprint(p)}, status=status)

    def find_change(change_id: int) -> changes.Change | None:
        if as_id(change_id) is None:
            return None
        with engine.connect() as conn:
            return changes.get(conn, change_id)

    @app.get("/changes/{change_id}/undo", response_class=HTMLResponse)
    def undo_confirm(request: Request, change_id: int):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        change = find_change(change_id)
        if change is None:
            return PlainTextResponse(state.translator.t(lang_of(request), "error.not_found"), status_code=404)
        return undo_view(request, sess, change)

    @app.post("/changes/{change_id}/undo", response_class=HTMLResponse)
    async def undo_post(request: Request, change_id: int):
        form = await request.form()          # the body only; everything else in the thread pool
        return await run_in_threadpool(undo_work, request, change_id, form)

    def undo_work(request: Request, change_id: int, form) -> Response:
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]),
                                                            f"/changes/{change_id}/undo",
                                                            str(form.get("csrf_token", ""))):
            return forbidden(request)
        change = find_change(change_id)
        if change is None:
            return PlainTextResponse(state.translator.t(lang_of(request), "error.not_found"), status_code=404)
        expect = str(form.get("expect", ""))[:64]
        wanted = {as_id(v) for v in form.getlist("rewrite")[:200]} - {None}
        expects = {k[7:]: str(v)[:64] for k, v in form.multi_items() if k.startswith("expect_")}
        if change.kind == changes.HOST_CREATE:
            done = hostcreate.run_host_undo(engine, open_npm, change, sess[1].name)
            if done.change_id is None:
                return undo_view(request, sess, change, error=done.error, status=409)
            if done.ok and wanted and dns_ready():
                with engine.connect() as conn:
                    kids = [k for k in changes.children(conn, change.id) if k.id in wanted]
                outcome: dict[str, list[str]] = {}
                for k in kids:
                    # the fingerprint of what the page showed is required: without it, refused
                    res = dnsedit.run_undo(engine, open_dns, k, sess[1].name, expect=expects.get(str(k.id), ""))
                    outcome.setdefault("deleted" if res.ok else "failed", []).append(k.subject)
                changes.merge_params(engine, done.change_id, {"rewrites": outcome})
            return redirect(f"/runs?change={done.change_id}#changes")
        if not dns_ready():
            return undo_view(request, sess, change, error="host.rewrites_off", status=400)
        done = dnsedit.run_undo(engine, open_dns, change, sess[1].name, expect=expect)
        if done.change_id is None:
            return undo_view(request, sess, change, error=done.error, status=409)
        return redirect(f"/runs?change={done.change_id}#changes")

    @app.get("/connection", response_class=HTMLResponse)
    def connection(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        return render(request, "connection.html", {"s": summary(), "checks": None}, sess=sess)

    @app.post("/connection", response_class=HTMLResponse)
    def run_check(request: Request, csrf_token: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), "/connection",
                                                            csrf_token):
            return forbidden(request)
        checks: list[Check] = []
        if settings.npm_configured:
            checks += npm_provider.check(settings.npm_url, settings.npm_user, settings.npm_password,
                                         verify=settings.npm_verify, transport=state.npm_transport)
        else:
            checks.append(Check("npm", "config", "unknown", "detail.not_configured"))
        if settings.dns_provider == "none":
            checks.append(Check("dns", "config", "unknown", "detail.dns.disabled"))
        elif settings.adguard_configured:
            checks += adguard_provider.check(settings.adguard_url, settings.adguard_user, settings.adguard_password,
                                             settings.rewrite_target, verify=settings.adguard_verify,
                                             transport=state.dns_transport)
        else:
            checks.append(Check("dns", "config", "unknown", "detail.not_configured"))
        return render(request, "connection.html", {"s": summary(), "checks": checks}, sess=sess)

    # --- SSH targets (stage 3b) -----------------------------------------------------------

    def not_found(request: Request) -> PlainTextResponse:
        return PlainTextResponse(state.translator.t(lang_of(request), "error.not_found"), status_code=404)

    def pin_form(host: str, port: int, host_key: str) -> str:
        return f"pin|{host}|{port}|{host_key}"

    def setup_block(request: Request, user: str, receiver: str | None) -> str | None:
        """The text to paste on a target; None while the receiving command or the client key
        is missing (the page says which)."""
        key = client_key()[0]
        if key is None or not receiver:
            return None
        return sshsetup.block(user, receiver, key.public, settings.ssh_source,
                              state.translator.t(lang_of(request), "targets.key.sender"))

    def target_view(request: Request, sess, row: sshtargets.Row, *, status: int = 200, **ctx) -> HTMLResponse:
        """One target: its values, the form and the setup block (of the stored values)."""
        return render(request, "target_edit.html", {
            "row": row, "problems": [], "block": setup_block(request, row.username, row.receiver),
            "install": sshsetup.install_block(row.receiver),
            "key": client_key()[0], "source": settings.ssh_source, "max_receiver": sshsetup.MAX_RECEIVER, **ctx},
            sess=sess, status=status)

    def targets_view(request: Request, sess, *, form: sshtargets.Form | None = None,
                     checked: sshtargets.Checked | None = None, error: str | None = None,
                     notice: str | None = None, status: int = 200) -> HTMLResponse:
        sshdeliver.close_stale(engine)
        with engine.connect() as conn:
            rows = sshtargets.all_rows(conn)
            pushes = sshdeliver.recent(conn)
            agents, latest = agent_targets.all_rows(conn), deliver.latest(conn)
        key, key_error = client_key()
        main = None
        if (rows or agents) and settings.npm_configured:
            inv = load(with_dns=False)
            main = inv.main_cert if inv.npm_ok else None
        return render(request, "targets.html", {"pushes": pushes, "main": main,
            "rows": rows, "form": form or sshtargets.Form(), "checked": checked, "error": error, "notice": notice,
            "key": key, "key_error": key_error, "key_file": settings.ssh_key_file,
            "source": settings.ssh_source, "max_receiver": sshsetup.MAX_RECEIVER,
            "max_targets": sshtargets.MAX_TARGETS, "agents": agents, "latest": latest, "agent": agent_state(),
            }, sess=sess, status=status)

    @app.get("/targets", response_class=HTMLResponse)
    def targets_page(request: Request, done: str = ""):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        notice = done if done in ("added", "saved", "removed", "offered") else None
        return targets_view(request, sess, notice=notice)

    @app.post("/targets/new", response_class=HTMLResponse)
    def target_new(request: Request, csrf_token: str = Form(""), name: str = Form(""), host: str = Form(""),
                   port: str = Form(""), username: str = Form(""), host_key: str = Form(""),
                   push_default: str = Form(""), confirmed: str = Form(""), receiver: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), "/targets/new",
                                                            csrf_token):
            return forbidden(request)
        form = sshtargets.Form(name[:300], host[:300], port[:10], username[:100], host_key[:16384],
                               push_default == "1", receiver[:1000])
        with engine.connect() as conn:
            checked = sshtargets.check(form, conn)
        if not checked.ok:
            return targets_view(request, sess, form=form, checked=checked, status=400)
        binding = auth.session_binding(sess[0])
        if checked.host_key is None:
            # no key pasted: show the key the target presents now and ask for confirmation
            scanned = state.scan(checked.host, checked.port)
            if scanned is None:
                return targets_view(request, sess, form=form, error="targets.err.scan", status=502)
            if sshpush.parse_host_key(scanned.host_key) is None:
                return targets_view(request, sess, form=form, error="targets.err.scan_key", status=502)
            return render(request, "target_confirm.html", {
                "form": form, "checked": checked, "scanned": scanned, "source": settings.ssh_source,
                "block": setup_block(request, checked.username, checked.receiver),
                "install": sshsetup.install_block(checked.receiver),
                "pin": state.csrf.make(binding, pin_form(checked.host, checked.port, scanned.host_key))}, sess=sess)
        if confirmed and not state.csrf.check(binding, pin_form(checked.host, checked.port, checked.host_key),
                                              confirmed):
            # the confirmation belongs to the address and key that were shown, nothing else
            return targets_view(request, sess, form=form, error="targets.err.confirm", status=409)
        new_id = sshtargets.add(engine, checked, checked.host_key, form.push_default)
        if new_id is None:
            with engine.connect() as conn:
                again = sshtargets.check(form, conn)
            if again.problems:
                return targets_view(request, sess, form=form, checked=again, status=409)
            return targets_view(request, sess, form=form, error="targets.err.confirm", status=409)
        log.info("SSH target %r added by %s (%r, host key %s)", checked.name, sess[1].name,
                 f"{checked.username}@{checked.host}:{checked.port}", checked.fingerprint)
        return redirect("/targets?done=added")

    # --- agent targets (stage 3d) -------------------------------------------------------------

    def agent_state() -> dict:
        """What the pages say about the port and the program."""
        return {"port": settings.agent_port, "error": state.agents.error, "version": agent_version}

    def agent_address(request: Request) -> str:
        """A proposal how targets reach ProxyKeep: as set, else the name in the browser's address."""
        if settings.agent_address:
            return agent_setup.address(settings.agent_address, settings.agent_port)
        host = next(iter(own_names(request)), "")
        host = f"[{host}]" if ":" in host else host
        return f"{host}:{settings.agent_port}" if agent_address_ok(host) else ""

    def agent_form(data) -> agent_setup.Form:
        return agent_setup.Form(
            agent_setup.COMMAND if data.get("kind") == agent_setup.COMMAND else agent_setup.RECEIVE,
            str(data.get("command", ""))[:5000],
            {k: str(data.get(k, ""))[:5000] for k in agent_setup.FIELDS})

    def agent_view(request: Request, sess, row: agent_targets.Row, *, status: int = 200, **ctx) -> HTMLResponse:
        with engine.connect() as conn:
            log_rows = deliver.recent(conn, row.id, 10)
        return render(request, "agent_edit.html", {
            "row": row, "problems": [], "name": row.name, "push_default": row.push_default,
            "form": agent_setup.form_of(row.setup), "address": agent_address(request), "deliveries": log_rows,
            "agent": agent_state(), "line": None, "silent": row.silent(datetime.now(UTC)),
            **ctx}, sess=sess, status=status)

    def agent_row(target_id: str) -> agent_targets.Row | None:
        with engine.connect() as conn:
            return agent_targets.get(conn, as_id(target_id)) if id_text(target_id) else None

    def agent_line(request: Request, sess, row: agent_targets.Row, address: str) -> HTMLResponse:
        """A new one-time code, shown once: only its digest is kept."""
        where = agent_setup.address(address, settings.agent_port)
        if where is None:
            return agent_view(request, sess, row, status=400, address=address,
                              problems=[certcheck.Problem("agents.err.address")])
        if not state.agents.start_if_needed():
            return agent_view(request, sess, row, status=503, address=address,
                              problems=[certcheck.Problem("agents.err.port")])
        code = agent_targets.new_code(engine, row.id)
        if code is None:
            return not_found(request)
        line = agent_setup.line(where, state.agents.identity().key_pin, row.id, code)
        log.info("set-up line for agent target %r made by %s", row.name, sess[1].name)
        return agent_view(request, sess, agent_row(str(row.id)), address=where, line=line)

    def agent_new_view(request: Request, sess, *, status: int = 200, **ctx) -> HTMLResponse:
        return render(request, "agent_new.html", {
            "problems": [], "name": "", "push_default": True, "form": agent_setup.Form(), "agent": agent_state(),
            "address": agent_address(request), **ctx}, sess=sess, status=status)

    @app.get("/agents/new", response_class=HTMLResponse)
    def agent_new(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        return agent_new_view(request, sess)

    @app.post("/agents/new", response_class=HTMLResponse)
    def agent_create(request: Request, data: dict = SMALL_FORM):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not form_ok(request, sess, "/agents/new", data.get("csrf_token", "")):
            return forbidden(request)
        form, address = agent_form(data), data.get("address", "")[:300]
        with engine.connect() as conn:
            name, problems = agent_targets.check_name(data.get("name", "")[:300], conn)
            count = len(agent_targets.all_rows(conn))
        text, more = agent_setup.check(form)
        problems += more
        if agent_setup.address(address, settings.agent_port) is None:
            problems.append(certcheck.Problem("agents.err.address"))
        if count >= agent_targets.MAX_TARGETS:
            problems.append(certcheck.Problem("targets.err.many", {"max": agent_targets.MAX_TARGETS}))
        default, new_id = data.get("push_default") == "1", None
        if not problems:
            new_id = agent_targets.add(engine, name, default, text)
            if new_id is None:
                problems = [certcheck.Problem("targets.err.name_taken", {"name": name})]
        if problems:
            return agent_new_view(request, sess, status=400, problems=problems, name=data.get("name", "")[:300],
                                  form=form, push_default=default, address=address)
        log.info("agent target %r added by %s", name, sess[1].name)
        return agent_line(request, sess, agent_row(str(new_id)), address)

    @app.get("/agents/{target_id}", response_class=HTMLResponse)
    def agent_get(request: Request, target_id: str, done: str = ""):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        row = agent_row(target_id)
        if row is None:
            return not_found(request)
        return agent_view(request, sess, row, notice=done if done in ("saved", "connected", "withdrawn") else None)

    @app.get("/agents/{target_id}/state")
    def agent_wait(request: Request, target_id: str):
        """For the page that shows a set-up line: has the code been used?"""
        sess = current(request)
        row = agent_row(target_id) if sess is not None else None
        if row is None:
            return JSONResponse({"state": "gone"}, status_code=404)
        if row.code_until is None:
            return JSONResponse({"state": "connected"})
        return JSONResponse({"state": "waiting" if row.code_until > datetime.now(UTC) else "over"})

    @app.post("/agents/{target_id}", response_class=HTMLResponse)
    def agent_save(request: Request, target_id: str, data: dict = SMALL_FORM):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        row = agent_row(target_id)
        if row is None:
            return not_found(request)
        if not form_ok(request, sess, f"/agents/{target_id}", data.get("csrf_token", "")):
            return forbidden(request)
        form, default = agent_form(data), data.get("push_default") == "1"
        with engine.connect() as conn:
            name, problems = agent_targets.check_name(data.get("name", "")[:300], conn, own_id=row.id)
        text, more = agent_setup.check(form)
        problems += more
        if not problems and not agent_targets.edit(engine, row.id, name, default, text):
            problems = [certcheck.Problem("targets.err.name_taken", {"name": name})]
        if problems:
            return agent_view(request, sess, row, status=400, problems=problems, name=data.get("name", "")[:300],
                              form=form, push_default=default)
        return redirect(f"/agents/{row.id}?done=saved")

    @app.post("/agents/{target_id}/line", response_class=HTMLResponse)
    def agent_line_post(request: Request, target_id: str, data: dict = SMALL_FORM):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        row = agent_row(target_id)
        if row is None:
            return not_found(request)
        if not form_ok(request, sess, f"/agents/{target_id}/line", data.get("csrf_token", "")):
            return forbidden(request)
        return agent_line(request, sess, row, data.get("address", "")[:300])

    @app.post("/agents/{target_id}/withdraw", response_class=HTMLResponse)
    def agent_withdraw(request: Request, target_id: str, data: dict = SMALL_FORM):
        """What waits does not go out any more. Undoing a switch does not do that by itself, as it
        does not take a certificate back from an SSH target either."""
        sess = current(request)
        if sess is None:
            return redirect("/login")
        row = agent_row(target_id)
        if row is None:
            return not_found(request)
        if not form_ok(request, sess, f"/agents/{target_id}/withdraw", data.get("csrf_token", "")):
            return forbidden(request)
        deliver.close_open(engine, state.agents.vault, row.id, deliver.WITHDRAWN)
        log.info("what waited for agent target %r withdrawn by %s", row.name, sess[1].name)
        return redirect(f"/agents/{row.id}?done=withdrawn")

    @app.post("/agents/{target_id}/delete", response_class=HTMLResponse)
    def agent_delete(request: Request, target_id: str, data: dict = SMALL_FORM):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        row = agent_row(target_id)
        if row is None:
            return not_found(request)
        if not form_ok(request, sess, f"/agents/{target_id}/delete", data.get("csrf_token", "")):
            return forbidden(request)
        if data.get("sure") != "1":
            return agent_view(request, sess, row, status=400, delete_error=True)
        if agent_targets.remove(engine, row.id):
            deliver.close_open(engine, state.agents.vault, row.id, deliver.REMOVED)
            log.info("agent target %r removed by %s", row.name, sess[1].name)
        return redirect("/targets?done=removed")

    def agent_findings() -> list[inventory.Finding]:
        with engine.connect() as conn:
            rows, latest = agent_targets.all_rows(conn), deliver.latest(conn)
        if not rows:
            return []
        found, at = [], datetime.now(UTC)
        if not state.agents.running:
            found.append(inventory.Finding("warn", "agent_port" if settings.agent_port else "agent_off", {},
                                           "/targets#agents"))
        for r in rows:
            d, link = latest.get(r.id), f"/agents/{r.id}"
            if r.silent(at):
                found.append(inventory.Finding("warn", "agent_silent", {"name": r.name, "date": r.seen_at}, link))
            elif d is not None and d.color in (sshpush.RED, sshpush.YELLOW) and (d.open or d.kind in (
                    deliver.EXPIRED, deliver.UNWRITABLE, deliver.LOST)):
                found.append(inventory.Finding("warn", "agent_trouble", {"name": r.name}, link))
            if r.paired and r.version and r.version != agent_version:
                found.append(inventory.Finding("info", "agent_old", {"name": r.name}, link))
        return found

    # --- pushing to targets (stages 3b and 3d) ------------------------------------------------

    def boxes(ticked: Ticked | None) -> dict:
        """What the macro target_boxes shows. Without `ticked`: as set for each target, but an agent
        target only once it is connected."""
        with engine.connect() as conn:
            rows, agents = sshtargets.all_rows(conn), agent_targets.all_rows(conn)
        if ticked is None:
            ticked = Ticked(frozenset(r.id for r in rows if r.push_default),
                            frozenset(r.id for r in agents if r.push_default and r.paired))
        return {"targets": rows, "ssh_key": client_key()[0] if rows else None, "agents": agents, "ticked": ticked}

    def keys_wanted() -> bool:
        """Is there a target that an ordered certificate could be sent to once more?"""
        have = boxes(None)
        return have["ssh_key"] is not None or bool(have["agents"])

    def ticked_ids(data: dict[str, str]) -> Ticked:
        """The boxes `ssh_<id>` and `agent_<id>` of a form (popped from `data`)."""
        def take(pattern: re.Pattern) -> frozenset[int]:
            names = [n for n in data if pattern.fullmatch(n)]
            return frozenset([int(pattern.fullmatch(n).group(1)) for n in names if data.pop(n) == "1"])
        return Ticked(take(SSH_BOX_RE), take(AGENT_BOX_RE))

    def send_plan(checked: upload.Checked, ticked: Ticked) -> Plan:
        """The targets, the client key for SSH and the bundle; problems go into
        `checked.problems` (so nothing is sent and nothing uploaded)."""
        if not ticked:
            return Plan()
        with engine.connect() as conn:
            rows = [r for r in sshtargets.all_rows(conn) if r.id in ticked.ssh]
            agents = [r for r in agent_targets.all_rows(conn) if r.id in ticked.agents]
        if len(rows) != len(ticked.ssh) or len(agents) != len(ticked.agents):
            checked.problems.append(certcheck.Problem("ssh_gone"))
            return Plan()
        key = None
        if rows:
            key, code = client_key()
            if key is None:
                checked.problems.append(certcheck.Problem("ssh_no_key", {"code": code}))
                return Plan()
        waits = [r.name for r in agents if not r.paired]
        if waits:
            checked.problems.append(certcheck.Problem("agent_not_paired", {"names": ", ".join(waits)}))
            return Plan()
        if not checked.ok or checked.key is None:
            return Plan()
        payload = sshpush.bundle(checked.certificate_pem, checked.chain_pem, checked.key)
        problem = sshpush.limits_problem(payload)
        if problem:
            checked.problems.append(problem)
            return Plan()
        return Plan(rows, key, agents, payload)

    def send(checked: upload.Checked, plan: Plan, actor: str, cert_action_id: int | None) -> tuple[int | None, bool]:
        """Push to the SSH targets in the background and let the agents fetch theirs: (id of the
        push, whether everything could be started). Must not raise, see launch_push."""
        push_id, good = None, True
        if plan.ssh:
            push_id = launch_push(checked, plan.ssh, plan.client, plan.payload, actor, cert_action_id)
            good = push_id is not None
        if plan.agents:
            try:
                deliver.offer(engine, state.agents.vault, plan.agents, plan.payload, name=checked.name,
                              sha256=checked.info.sha256.replace(":", "").lower(), not_after=checked.info.not_after,
                              actor=actor, cert_action_id=cert_action_id)
                with engine.connect() as conn:
                    latest = deliver.latest(conn)
                bad = [t.name for t in plan.agents if t.id in latest and latest[t.id].kind == deliver.UNWRITABLE]
                log.info("%r waits for %d agent(s), by %s", checked.name, len(plan.agents) - len(bad), actor)
                if bad:
                    log.error("%r could not be stored for the agents of %s", checked.name, ", ".join(map(repr, bad)))
                    good = False
            except Exception:  # noqa: BLE001 - never the key in a message
                log.exception("%r could not be put ready for the agents", checked.name)
                good = False
        return push_id, good

    def launch_push(checked: upload.Checked, targets: list[sshtargets.Row], client: sshpush.ClientKey,
                    payload: Secret, actor: str, cert_action_id: int | None) -> int | None:
        """Start the background push; None if it could not be started (logged, the push
        closed). After an upload NPM has the certificate already, so this must not raise."""
        push_id = None
        try:
            push_id = sshdeliver.start(engine, cert_action_id=cert_action_id, name=checked.name,
                                       sha256=checked.info.sha256.replace(":", "").lower(),
                                       not_after=checked.info.not_after, actor=actor, targets=targets)
            log.info("push %d of %r to %d SSH target(s) started by %s", push_id, checked.name, len(targets), actor)
            state.spawn(lambda: sshdeliver.run(engine, push_id, payload, client, push=state.push))
        except Exception:  # noqa: BLE001 - never the key in a message
            log.exception("push of %r to SSH targets could not be started", checked.name)
            if push_id is not None:
                try:
                    sshdeliver.close_now(engine, push_id)
                except Exception:  # noqa: BLE001 - the database may be the cause; close_stale cleans up later
                    log.exception("push %d could not be closed; it is closed once stale", push_id)
        return push_id

    def push_form_view(request: Request, sess, *, form: dict | None = None, checked=None, ticked=None,
                       error: str | None = None, status: int = 200) -> HTMLResponse:
        return render(request, "target_push.html", {"form": form or {}, "checked": checked, "error": error,
                                                    **boxes(ticked)},
            sess=sess, status=status)

    @app.get("/targets/push", response_class=HTMLResponse)
    def push_form(request: Request, target: str = "", agent: str = ""):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        one, other = as_id(target), as_id(agent)
        ticked = Ticked(frozenset([one] if one else []), frozenset([other] if other else []))
        return push_form_view(request, sess, ticked=ticked or None)

    @app.post("/targets/push", response_class=HTMLResponse)
    async def push_post(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request):
            return forbidden(request)
        data = await read_upload_form(request, PUSH_FIELDS)
        if isinstance(data, Response):
            return data
        key = Secret(data.pop("key", ""))
        if not state.csrf.check(auth.session_binding(sess[0]), "/targets/push", data.get("csrf_token", "")):
            return forbidden(request)
        return await run_in_threadpool(push_work, request, sess, data, key)

    def push_work(request: Request, sess, data: dict[str, str], key: Secret) -> Response:
        form = {"certificate": upload.public_text(data.get("certificate", "")[:upload.MAX_FIELD]),
                "chain": upload.public_text(data.get("chain", "")[:upload.MAX_FIELD])}
        ticked = ticked_ids(data)
        checked = upload.check("", data.get("certificate", ""), data.get("chain", ""), key, state.trust)
        if not ticked:
            checked.problems.append(certcheck.Problem("ssh_none"))
        plan = send_plan(checked, ticked)
        if not checked.ok:
            return push_form_view(request, sess, form=form, checked=checked, ticked=ticked, status=400)
        push_id, good = send(checked, plan, sess[1].name, cert_action_id=None)
        if not good:
            return push_form_view(request, sess, form=form, ticked=ticked, error="push.err.start", status=500)
        return redirect("/targets?done=offered" if plan.agents else f"/pushes/{push_id}")

    @app.get("/pushes/{push_id}", response_class=HTMLResponse)
    def push_page(request: Request, push_id: str):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        sshdeliver.close_stale(engine)
        with engine.connect() as conn:
            pushed = sshdeliver.get(conn, as_id(push_id)) if id_text(push_id) else None
        if pushed is None:
            return not_found(request)
        return render(request, "push.html", {"pushed": pushed}, sess=sess)

    @app.get("/targets/{target_id}", response_class=HTMLResponse)
    def target_get(request: Request, target_id: str):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        with engine.connect() as conn:
            row = sshtargets.get(conn, as_id(target_id)) if id_text(target_id) else None
        if row is None:
            return not_found(request)
        return target_view(request, sess, row)

    @app.post("/targets/{target_id}", response_class=HTMLResponse)
    def target_edit(request: Request, target_id: str, csrf_token: str = Form(""), name: str = Form(""),
                    username: str = Form(""), push_default: str = Form(""), receiver: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not id_text(target_id):
            return not_found(request)
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), f"/targets/{target_id}",
                                                            csrf_token):
            return forbidden(request)
        with engine.connect() as conn:
            row = sshtargets.get(conn, as_id(target_id))
            if row is None:
                return not_found(request)
            clean, problems = sshtargets.check_name(name[:300], conn, own_id=row.id)
        user, more = sshtargets.check_user(username[:100])
        problems += more
        command, more = sshsetup.check_receiver(receiver[:1000])
        problems += more
        if not problems and not sshtargets.edit(engine, row.id, clean, user, push_default == "1", command):
            problems = [certcheck.Problem("targets.err.name_taken", {"name": clean})]
        if problems:
            return target_view(request, sess, row, status=400, problems=problems, name=name[:300],
                               username=username[:100], push_default=push_default == "1", receiver=receiver[:1000])
        return redirect("/targets?done=saved")

    @app.post("/targets/{target_id}/delete", response_class=HTMLResponse)
    def target_delete(request: Request, target_id: str, csrf_token: str = Form(""), sure: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not id_text(target_id):
            return not_found(request)
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]),
                                                            f"/targets/{target_id}/delete", csrf_token):
            return forbidden(request)
        with engine.connect() as conn:
            row = sshtargets.get(conn, as_id(target_id))
        if row is None:
            return not_found(request)
        if sure != "1":
            return target_view(request, sess, row, status=400, delete_error=True)
        sshtargets.remove(engine, row.id)
        log.info("SSH target %r removed by %s", row.name, sess[1].name)
        return redirect("/targets?done=removed")

    # --- orders at the ACME CA (stage 4c) ---------------------------------------------------

    def ca_name(directory: str) -> str:
        return urlsplit(directory).hostname or directory

    def form_ok(request: Request, sess, action: str, csrf_token: str) -> bool:
        return same_origin(request) and state.csrf.check(auth.session_binding(sess[0]), action, csrf_token)

    def orders_view(request: Request, sess, *, error: str | None = None, status: int = 200) -> HTMLResponse:
        with engine.connect() as conn:
            rows = acme_orders.recent(conn)
        running = any(o.running for o in rows)
        inv = load(with_dns=False) if not running else None      # that page comes again every 15 s
        main = (inventory.to_renew(inv, settings.acme_names) or inv.main_cert) if inv is not None else None
        ends = main.not_after if main is not None else None
        ours = main is not None and main.info is not None and bool(set(main.info.names) & set(settings.acme_names))
        due = ends - timedelta(days=settings.acme_renew_days) if ends and ours and settings.acme_renew_days else None
        return render(request, "orders.html", {
            "rows": rows, "need": acme_missing(settings), "names": settings.acme_names, "inv": inv, "ends": ends,
            "ours": ours, "due": due, "renew_days": settings.acme_renew_days, "running": running,
            "rollout": settings.acme_rollout, "ca": ca_name(settings.acme_directory or ""), "error": error},
            sess=sess, status=status)

    @app.get("/orders", response_class=HTMLResponse)
    def orders_page(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        return orders_view(request, sess)

    @app.post("/orders/new", response_class=HTMLResponse)
    def order_new(request: Request, csrf_token: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not form_ok(request, sess, "/orders/new", csrf_token):
            return forbidden(request)
        if acme_missing(settings):
            return orders_view(request, sess, error="order.err.not_ready", status=409)
        try:
            store = acme_store(settings).store_id()
        except KeyStoreError as exc:
            return orders_view(request, sess, error=f"order.key.{exc.code}", status=409)
        order_id = acme_orders.start(engine, names=settings.acme_names, directory=settings.acme_directory,
                                     store=store, actor=sess[1].name, at=state.worker.now())
        if order_id is None:
            return orders_view(request, sess, error="order.err.running", status=409)
        log.info("ACME order %d started by %s", order_id, sess[1].name)
        state.worker.wake()
        return redirect(f"/orders/{order_id}")

    # --- the set-up for orders (stage 4e) ---------------------------------------------------

    SETUP_DONE = ("created", "found", "adopted")

    def provider_words(exc: Exception) -> tuple[str, dict]:
        """A text for the page; of the CA's answer only its own problem text."""
        if isinstance(exc, KeyStoreError):
            return f"detail.acme.key_{exc.code}", {}
        problem = getattr(exc, "problem", None)
        if problem is not None:
            return "detail.acme.refused", {"type": problem.type or "?", "detail": problem.detail}
        return f"err.{exc.kind}", {"status": exc.status or ""}

    def setup_names() -> list[str]:
        """The names whose records an order would need, one per place in the DNS."""
        return list(dict.fromkeys(n.removeprefix("*.") for n in settings.acme_names))

    def web_link(url: str | None) -> str | None:
        """An address from the CA, if it may become a link."""
        try:
            return url if url and urlsplit(url).scheme in ("https", "http") else None
        except ValueError:
            return None

    def acme_setup_view(request: Request, sess, *, error: tuple[str, str, dict] | None = None, hint: str | None = None,
                        checks: list[Check] | None = None, steps: list | None = None, tried: str | None = None,
                        done: str | None = None, status: int = 200) -> HTMLResponse:
        """`error`: the card it belongs to (account, adopt, dns), text and parameters."""
        have, has_key, offer, broken, terms = "off", False, None, None, None
        if settings.acme_configured:
            try:
                has_key = acme_store(settings).account(settings.acme_directory) is not None
                have = "there" if acme_account.recover(settings, state.acme_transport) else "missing"
            except ProviderError as exc:
                have = "missing"                     # if the CA did answer, registering may still work
                broken = provider_words(exc) if getattr(exc, "problem", None) is None else None
            except KeyStoreError as exc:
                has_key = exc.code != keystore.MISSING
                have, broken = ("unusable", provider_words(exc)) if has_key else ("missing", None)
            if have == "missing" and broken is None:
                # the form needs the CA's terms and whether it wants an EAB
                with acme_account.open_client(settings, None, None, timeout=READ_TIMEOUT,
                                              transport=state.acme_transport) as client:
                    try:
                        offer = client.directory()
                    except ProviderError as exc:
                        broken = provider_words(exc)
                terms = web_link(offer.terms) if offer is not None else None
        return render(request, "acme_setup.html", {
            "need": acme_missing(settings), "have": have, "has_key": has_key, "offer": offer, "broken": broken,
            "terms": terms,
            "ca": ca_name(settings.acme_directory or ""), "names": settings.acme_names, "places": setup_names(),
            "dns": settings.acme_dns_provider, "secret": bool(settings.acme_key_secret), "email": settings.acme_email,
            "eab": settings.acme_eab_kid is not None, "renew_days": settings.acme_renew_days,
            "rollout": settings.acme_rollout, "error": error, "hint": hint, "checks": checks, "steps": steps,
            "tried": tried, "done": done}, sess=sess, status=status)

    @app.get("/orders/setup", response_class=HTMLResponse)
    def acme_setup(request: Request, done: str = ""):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        return acme_setup_view(request, sess, done=done if done in SETUP_DONE else None)

    async def acme_setup_form(request: Request, action: str, fields: tuple[str, ...], work: Callable) -> Response:
        """The forms of that page. They may hold a key, so they are read like an upload."""
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request):
            return forbidden(request)
        data = await read_upload_form(request, ("csrf_token", *fields))
        if isinstance(data, Response):
            return data
        if not state.csrf.check(auth.session_binding(sess[0]), action, data.pop("csrf_token", "")):
            return forbidden(request)
        hidden = {k: Secret(data.pop(k, "")) for k in ("kid", "hmac", "key") if k in fields}
        return await run_in_threadpool(work, request, sess, data, **hidden)

    @app.post("/orders/setup/account", response_class=HTMLResponse)
    async def acme_register(request: Request):
        return await acme_setup_form(request, "/orders/setup/account", ("kid", "hmac", "accept"), acme_register_work)

    def acme_register_work(request: Request, sess, data: dict[str, str], *, kid: Secret, hmac: Secret) -> Response:
        def refuse(key: str, params: dict | None = None, *, status: int = 400, hint: str | None = None) -> Response:
            return acme_setup_view(request, sess, error=("account", key, params or {}), hint=hint, status=status)
        if not settings.acme_configured:
            return refuse("order.err.not_ready", status=409)
        used = settings                                  # with the values of the form, which are kept nowhere
        kid_text, mac_text = kid.reveal().strip(), hmac.reveal().strip()
        if kid_text or mac_text:
            if not (kid_text and mac_text):
                return refuse("acme.setup.err.both")
            if not EAB_KID_RE.fullmatch(kid_text):
                return refuse("acme.setup.err.kid")
            if jws.mac_key(mac_text) is None:
                return refuse("acme.setup.err.hmac")
            used = replace(settings, acme_eab_kid=kid_text, acme_eab_hmac=mac_text)
        try:
            with state.account_work:                     # a second click finds what the first one made
                account = acme_account.register(used, accept_terms=data.get("accept") == "1",
                                                transport=state.acme_transport)
        except acme_account.TermsNotAccepted:
            return refuse("acme.setup.err.terms")
        except acme_account.BindingMissing:
            return refuse("acme.setup.err.binding")
        except (KeyStoreError, ProviderError) as exc:
            used_up = used.acme_eab_kid is not None and getattr(exc, "type", None) == "unauthorized"
            return refuse(*provider_words(exc), status=502, hint="acme.setup.eab_once" if used_up else None)
        if account.status != "valid":
            return refuse("detail.acme.account_state", {"state": account.status}, status=502)
        log.info("ACME account %s by %s", "created" if account.created else "found", sess[1].name)
        return redirect(f"/orders/setup?done={'created' if account.created else 'found'}")

    @app.post("/orders/setup/adopt", response_class=HTMLResponse)
    async def acme_adopt(request: Request):
        return await acme_setup_form(request, "/orders/setup/adopt", ("key", "replace"), acme_adopt_work)

    def acme_adopt_work(request: Request, sess, data: dict[str, str], *, key: Secret) -> Response:
        def refuse(text: str, params: dict | None = None, *, status: int = 409) -> Response:
            return acme_setup_view(request, sess, error=("adopt", text, params or {}), status=status)
        if not settings.acme_configured:
            return refuse("order.err.not_ready")
        try:
            account_key = jws.read_key(key.reveal().encode("utf-8", "replace"))
        except jws.KeyTextError as exc:
            return refuse(f"acme.setup.err.key_{exc.code}", status=400)
        try:
            with state.account_work:
                result = acme_account.adopt(settings, account_key, replace=data.get("replace") == "1",
                                            standstill=lambda: standstill(engine), transport=state.acme_transport)
        except acme_account.OtherKey:
            return refuse("acme.setup.err.other")
        except acme_account.NoSuchAccount:
            return refuse("acme.setup.err.unknown")
        except acme_account.OrderRunning:
            return refuse("acme.setup.err.order")
        except acme_account.JobBusy:
            return refuse("acme.setup.err.busy")
        except (KeyStoreError, ProviderError) as exc:
            return refuse(*provider_words(exc), status=502)
        if result.status != "valid":
            return refuse("detail.acme.account_state", {"state": result.status})
        log.info("ACME account taken over by %s", sess[1].name)
        return redirect("/orders/setup?done=adopted")

    @app.post("/orders/setup/check", response_class=HTMLResponse)
    def acme_check(request: Request, csrf_token: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not form_ok(request, sess, "/orders/setup/check", csrf_token):
            return forbidden(request)
        checks = acme_account.check(settings, state.acme_transport) if settings.acme_configured else []
        return acme_setup_view(request, sess, checks=checks + txt.check(settings, state.txt_transport))

    @app.post("/orders/setup/dns", response_class=HTMLResponse)
    def acme_dns_trial(request: Request, csrf_token: str = Form(""), place: str = Form("")):
        """Writes to the public zone: only at the names of the certificate, and only on a click."""
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not form_ok(request, sess, "/orders/setup/dns", csrf_token):
            return forbidden(request)
        if settings.acme_dns_provider == "none" or place not in setup_names():
            return acme_setup_view(request, sess, error=("dns", "acme.setup.err.place", {}), status=400)
        if not state.dns_trial.acquire(blocking=False):
            return acme_setup_view(request, sess, error=("dns", "acme.setup.err.trial", {}), status=409)
        steps: list[txt.Step] = []
        try:
            with txt.open_provider(settings, timeout=TRIAL_TIMEOUT, transport=state.txt_transport) as provider:
                ok = txt.trial(provider, dns_name(place), steps.append)
        finally:
            state.dns_trial.release()
        log.info("DNS provider tried at %s by %s: %s", place, sess[1].name, "ok" if ok else "failed")
        return acme_setup_view(request, sess, steps=steps, tried=dns_name(place))

    def find_order(order_id: str) -> acme_orders.Order | None:
        if not id_text(order_id):
            return None
        with engine.connect() as conn:
            return acme_orders.get(conn, as_id(order_id))

    def order_key(order: acme_orders.Order) -> Secret:
        if not settings.acme_configured:
            raise KeyStoreError("no_secret", f"order-{order.id}")
        return keystore.key_pem(acme_store(settings).order(str(order.id)))

    def order_view(request: Request, sess, order: acme_orders.Order, *, checked: upload.Checked | None = None,
                   error: str | None = None, name: str | None = None, ticked: Ticked | None = None,
                   status: int = 200) -> HTMLResponse:
        info = longer = action = pushed = None
        offered: list[deliver.Delivery] = []
        main_ends, rolls = None, False
        elsewhere, clicked = False, checked is not None
        if settings.acme_configured:
            try:
                elsewhere = order.store != acme_store(settings).store_id()
            except KeyStoreError as exc:
                error = error or f"order.key.{exc.code}"
        with engine.connect() as conn:
            roll = rollout.get(conn, order.id)
            rolled = runs.rolled_out(conn, roll.cert_to) if roll is not None and roll.cert_to else []
        if order.certificate:
            info = certs.read(order.certificate)
        if order.status == acme_orders.FETCHED:
            inv = load(with_dns=False)
            ours = inventory.to_renew(inv, settings.acme_names)
            main = ours or inv.main_cert
            if main is not None and main.not_after is not None:
                main_ends = main.not_after
                longer = acme_orders.is_successor(order.not_after, main_ends, datetime.now(UTC))
                names = set(settings.acme_names)
                if settings.acme_rollout and roll is None and not elsewhere and ours is not None:
                    with engine.connect() as conn:       # the same choice as in the background job
                        first = rollout.newest(conn, order.store, names, main_ends, datetime.now(UTC))
                    rolls = first is not None and first.id == order.id
            if checked is None and not elsewhere:        # what the upload would say, before anybody clicks
                try:
                    checked = upload.check("", order.certificate, "", order_key(order), state.trust, inv)
                except KeyStoreError as exc:
                    error = error or f"order.key.{exc.code}"
        if order.cert_action_id is not None:
            sshdeliver.close_stale(engine)
            with engine.connect() as conn:
                action = certactions.get(conn, order.cert_action_id)
                pushed = sshdeliver.for_upload(conn, order.cert_action_id)
        if roll is not None and roll.push_id is not None and pushed is None:    # it was in NPM already
            with engine.connect() as conn:
                pushed = sshdeliver.get(conn, roll.push_id)
        if order.sha256:
            with engine.connect() as conn:
                offered = deliver.for_certificate(conn, order.sha256.replace(":", "").lower())
        return render(request, "order.html", {
            "o": order, "info": info, "longer": longer, "main_ends": main_ends, "checked": checked, "error": error,
            "elsewhere": elsewhere, "clicked": clicked, "action": action, "pushed": pushed,
            "offered": offered, "ca": ca_name(order.directory),
            "name": name if name is not None else (upload.default_name(info) if info else ""),
            "wait": settings.acme_dns_wait, "can": order_can(order), "key_left": order.key_left(state.worker.now()),
            "replaced": settings.acme_renew_days > 0 and set(order.names) >= set(settings.acme_names),
            "over": order.not_after is not None and order.not_after <= datetime.now(UTC),
            "roll": roll, "rolled": rolled, "rolls": rolls, "renew_days": settings.acme_renew_days, **boxes(ticked)},
            sess=sess, status=status)

    @app.get("/orders/{order_id}", response_class=HTMLResponse)
    def order_get(request: Request, order_id: str):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        order = find_order(order_id)
        return order_view(request, sess, order) if order is not None else not_found(request)

    def order_can(order: acme_orders.Order) -> str | None:
        """What the red button does: stop a running order, throw a result away, or delete the
        key of an uploaded one."""
        if order.running:
            return "stop"
        if order.status == acme_orders.FETCHED:
            return "discard"
        return "forget" if order.has_key else None

    @app.post("/orders/{order_id}/end", response_class=HTMLResponse)
    def order_end(request: Request, order_id: str, csrf_token: str = Form(""), what: str = Form("")):
        """Does what the button said (`what`), nothing else: a click on "stop" must not throw away
        the certificate that arrived since the page was loaded."""
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not form_ok(request, sess, f"/orders/{order_id}/end", csrf_token):
            return forbidden(request)
        order = find_order(order_id)
        if order is None:
            return not_found(request)
        for _ in range(5):                               # the background job may be writing just now
            if order_can(order) != what:
                break                                    # the page shows what it has become
            at = state.worker.now()
            try:
                if what == "stop":
                    acme_orders.end(engine, order, at, acme_orders.STOPPED)
                elif what == "discard":
                    acme_orders.end(engine, order, at, acme_orders.DISCARDED)
                    with engine.connect() as conn:
                        roll = rollout.get(conn, order.id)
                    if roll is not None and roll.running:
                        rollout.end(engine, roll, at, rollout.STOPPED, "discarded")
                else:
                    acme_orders.save(engine, order, at, key_until=at, next_at=at)
            except acme_orders.Gone:
                order = find_order(order_id)
                continue
            log.info("ACME order %d (%s): %s by %s", order.id, order.status, what, sess[1].name)
            break
        state.worker.wake()
        return redirect(f"/orders/{order.id}")

    @app.post("/orders/{order_id}/rollout", response_class=HTMLResponse)
    def order_rollout(request: Request, order_id: str, csrf_token: str = Form(""), step: str = Form("")):
        """End the roll-out, or do not wait for the time of its next try."""
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not form_ok(request, sess, f"/orders/{order_id}/rollout", csrf_token):
            return forbidden(request)
        order = find_order(order_id)
        if order is None:
            return not_found(request)
        with engine.connect() as conn:
            roll = rollout.get(conn, order.id)
        if roll is not None and roll.running and step in ("stop", "retry"):
            at = state.worker.now()
            try:
                if step == "stop":
                    rollout.end(engine, roll, at, rollout.STOPPED, "by_hand")
                else:
                    rollout.save(engine, roll, at, next_at=at)
                log.info("roll-out of order %d: %s by %s", order.id, step, sess[1].name)
            except acme_orders.Gone:                         # it ended meanwhile
                pass
            state.worker.wake()
        return redirect(f"/orders/{order.id}")

    @app.post("/orders/{order_id}/upload", response_class=HTMLResponse)
    async def order_upload(request: Request, order_id: str):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request):
            return forbidden(request)
        data = await read_upload_form(request, ("csrf_token", "name"))
        if isinstance(data, Response):
            return data
        if not state.csrf.check(auth.session_binding(sess[0]), f"/orders/{order_id}/upload",
                                data.get("csrf_token", "")):
            return forbidden(request)
        return await run_in_threadpool(order_upload_work, request, sess, order_id, data)

    def order_upload_work(request: Request, sess, order_id: str, data: dict[str, str]) -> Response:
        """The certificate of an order into NPM and to the ticked SSH targets; once it is in
        NPM, to SSH targets only (as long as the key is kept)."""
        order = find_order(order_id)
        if order is None:
            return not_found(request)
        if order.status == acme_orders.UPLOADING or (
                order.status == acme_orders.UPLOADED and order.key_until <= state.worker.now()):
            return redirect(f"/orders/{order.id}")       # a second click on the way into NPM
        ticked, name = ticked_ids(data), upload.clean_name(data.get("name", ""))[:upload.MAX_NAME * 2]
        if not order.has_key:
            return order_view(request, sess, order, error="order.err.no_result", status=409)
        try:
            key = order_key(order)
        except KeyStoreError as exc:
            return order_view(request, sess, order, error=f"order.key.{exc.code}", status=409)
        if order.status == acme_orders.UPLOADED:
            checked = upload.check(name, order.certificate, "", key, state.trust)
            if not ticked:
                checked.problems.append(certcheck.Problem("ssh_none"))
            plan = send_plan(checked, ticked)
            if not checked.ok:
                return order_view(request, sess, order, checked=checked, ticked=ticked, status=400)
            push_id, _good = send(checked, plan, sess[1].name, cert_action_id=order.cert_action_id)
            return redirect(f"/pushes/{push_id}" if push_id is not None else f"/orders/{order.id}")
        inv = load(with_dns=False)
        if not inv.npm_ok:
            return order_view(request, sess, order, error="upload.err.npm", name=name, ticked=ticked, status=502)
        checked = upload.check(name, order.certificate, "", key, state.trust, inv)
        plan = send_plan(checked, ticked)
        if not checked.ok:
            return order_view(request, sess, order, checked=checked, name=name, ticked=ticked, status=400)
        try:                                             # the second click of a double click ends here
            order, npm_id, result = rollout.into_npm(engine, order, checked, inv, open_npm=open_npm,
                                             actor=sess[1].name, now=state.worker.now,
                                             keep_key=keys_wanted())             # to send once more
        except acme_orders.Gone:
            return redirect(f"/orders/{order.id}")
        if result is not None and not result.ok:
            with engine.connect() as conn:
                action = certactions.get(conn, result.action_id)
            return order_view(request, sess, order, error=action.message if action else "upload.msg.refused",
                              name=name, ticked=ticked, status=502)
        action_id = result.action_id if result is not None else None
        send(checked, plan, sess[1].name, cert_action_id=action_id)          # and on to the switch
        state.worker.wake()
        main = inventory.to_renew(inv, settings.acme_names) or inv.main_cert
        if main is not None:
            return redirect(f"/switch?from={main.npm.id}&to={npm_id}"
                            + (f"&upload={action_id}" if action_id is not None else ""))
        return redirect(f"/orders/{order.id}")

    def order_findings(inv: inventory.Inventory) -> list[inventory.Finding]:
        if settings.acme_directory is None:
            return []
        with engine.connect() as conn:
            rows = acme_orders.recent(conn, 20)
            at = acme_orders.now(conn)
            roll = rollout.latest(conn)
            fetched = [o for o in acme_orders.with_certificate(conn) if o.status == acme_orders.FETCHED]
        try:
            store = acme_store(settings).store_id() if settings.acme_configured else None
        except KeyStoreError:
            store = None
        found = rollout_findings(roll, at) if roll is not None else []
        if settings.acme_names and settings.acme_renew_days and not any(o.running for o in rows):
            main = ends_soon(settings, inv, at)
            if main is not None and not successor_there(settings, inv, fetched, main, at) and acme_missing(settings):
                found.append(inventory.Finding("warn", "order_blocked", {"until": main.not_after}, "/orders/setup"))
        for i, o in enumerate(rows):
            link, params = f"/orders/{o.id}", {"id": o.id}
            fresh = o.running or at - (o.finished_at or o.started_at) < timedelta(days=30)
            late = o.overdue(at, timedelta(hours=2))         # longer than any pause of the job
            if o.running and late:
                found.append(inventory.Finding("warn", "order_stuck", params, link))
            elif o.running:
                found.append(inventory.Finding("warn" if o.error else "info",
                                               "order_trouble" if o.error else "order_running", params, link))
            elif o.status == acme_orders.FETCHED and store is not None and o.store != store \
                    and at - (o.finished_at or o.started_at) > ABANDONED:
                found.append(inventory.Finding("warn", "order_elsewhere", params, link))
            elif o.status == acme_orders.FETCHED and not (roll is not None and roll.running and roll.order_id == o.id):
                found.append(inventory.Finding("info", "order_fetched", {**params, "until": o.not_after}, link))
            elif o.status == acme_orders.FAILED and i == 0:
                found.append(inventory.Finding("warn", "order_failed", params, link))
            if fresh and (o.records_left or (o.records and late and not o.running)):
                found.append(inventory.Finding("warn", "order_records", params, link))
            if o.key_left(at):
                found.append(inventory.Finding("warn", "order_key", params, link))
        return found

    def rollout_findings(roll: rollout.Rollout, at: datetime) -> list[inventory.Finding]:
        """The last roll-out: nobody was there, so the overview tells how it went."""
        params, link = {"id": roll.order_id}, f"/orders/{roll.order_id}"
        if roll.running:
            late = roll.next_at is not None and at - roll.next_at > timedelta(hours=2)
            key = "rollout_stuck" if late else "rollout_trouble" if roll.error else "rollout_running"
            return [inventory.Finding("info" if key == "rollout_running" else "warn", key, params, link)]
        if at - roll.finished_at > timedelta(days=30):
            return []
        if roll.status == rollout.FAILED:
            return [inventory.Finding("danger", "rollout_failed", params, link)]
        if roll.status == rollout.DONE:
            return [inventory.Finding("info", "rollout_done", {**params, "date": roll.finished_at}, link)]
        return []

    # --- certificate switch (stage 2) ------------------------------------------------------

    def run_findings() -> list[inventory.Finding]:
        with engine.connect() as conn:
            last = runs.latest(conn)
            busy = runs.lock_busy(conn)
        if last is None:
            return []
        link = f"/runs/{last.id}"
        if last.status == runs.ERROR:
            return [inventory.Finding("danger", "run_error", {"id": last.id}, link)]
        if last.status == runs.RUNNING:
            if busy is None:
                return [inventory.Finding("warn", "run_unfinished", {"id": last.id}, link)]
            return [inventory.Finding("info", "run_running", {"id": last.id}, link)]
        return []

    def action_findings() -> list[inventory.Finding]:
        with engine.connect() as conn:
            left = certactions.unfinished(conn)
            open_changes = changes.unfinished(conn)
        found = [inventory.Finding("warn", "action_unfinished", {"id": a.npm_cert_id or "?", "name": a.name},
                                   "/runs#actions") for a in left[:3]]
        return found + [inventory.Finding("warn", "change_unfinished", {"id": c.npm_host_id or "?", "name": c.subject},
                                          "/runs#changes") for c in open_changes[:3]]

    def own_names(request: Request) -> set[str]:
        """The name ProxyKeep was reached under: a proxy host carrying it goes last."""
        host = (request.headers.get("host") or "").strip().lower()
        if host.startswith("["):
            return {host[1:host.find("]")]} if "]" in host else set()
        return {host.rsplit(":", 1)[0]} if host else set()

    def id_text(value: str) -> bool:
        """An id in a path exactly as the pages write it (no "1.0", " 1", "+1")."""
        return bool(ID_RE.fullmatch(value)) and as_id(value) is not None

    def as_id(value: object) -> int | None:
        try:
            n = int(str(value))
        except (TypeError, ValueError):
            return None
        return n if 0 < n < 2**31 else None

    def runner() -> switch.Runner:
        def open_npm():
            return npm_provider.NpmClient(settings.npm_url, settings.npm_user, settings.npm_password,
                                          verify=settings.npm_verify, timeout=WRITE_TIMEOUT,
                                          transport=state.npm_transport, tokens=state.tokens)
        return switch.Runner(engine, open_npm, state.probe, settings.probe_target, sleep=state.sleep)

    def launch(run_id: int, holder: str, work: Callable[[], object]) -> None:
        """Hand the run to the background; if that fails, end the run and free the lock
        at once instead of leaving both for the stale timeout."""
        try:
            state.spawn(work)
        except Exception:
            runs.finish(engine, run_id, runs.ERROR, done=0, message="run.msg.internal", params={"error": "start"})
            runs.release(engine, holder)
            raise

    def switch_page(request: Request, sess, from_id: int | None, to_id: int | None, *, error: str | None = None,
                    status: int = 200, chosen: set[int] | None = None, uploaded: int | None = None) -> HTMLResponse:
        action = None
        if uploaded is not None:
            with engine.connect() as conn:
                action = certactions.get(conn, uploaded)
            if (action is None or action.kind != certactions.UPLOAD or action.status != certactions.OK
                    or action.npm_cert_id != to_id):
                action = None
        inv = load(with_dns=False)
        plan = None
        if inv.npm_ok:
            from_id = from_id or inv.main_cert_id
            if to_id is None:
                to_id = switch.proposal(inv, from_id, state.trust)
            plan = switch.build(inv, from_id, to_id, own_names(request), state.trust)
        if action is not None:
            sshdeliver.close_stale(engine)
        with engine.connect() as conn:
            busy = runs.lock_busy(conn)
            pushed = sshdeliver.for_upload(conn, action.id) if action is not None else None
            offered = deliver.for_upload(conn, action.id) if action is not None else []
        return render(request, "switch.html", {
            "inv": inv, "plan": plan, "from_id": from_id, "to_id": to_id, "busy": busy, "error": error,
            "chosen": chosen, "probe": settings.probe_target, "uploaded": action, "pushed": pushed, "offered": offered},
            sess=sess, status=status)

    @app.get("/switch", response_class=HTMLResponse)
    def switch_get(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        q = request.query_params
        return switch_page(request, sess, as_id(q.get("from")), as_id(q.get("to")), uploaded=as_id(q.get("upload")))

    @app.post("/switch", response_class=HTMLResponse)
    def switch_post(request: Request, csrf_token: str = Form(""), cert_from: str = Form(""),
                    cert_to: str = Form(""), host: list[str] = Form([])):  # noqa: B008 - FastAPI form list
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), "/switch", csrf_token):
            return forbidden(request)
        from_id, to_id = as_id(cert_from), as_id(cert_to)
        ids = {as_id(h) for h in host}
        if from_id is None or to_id is None or None in ids:
            return PlainTextResponse(state.translator.t(lang_of(request), "error.invalid_form"), status_code=400)
        if not ids:
            return switch_page(request, sess, from_id, to_id, error="switch.err.none", status=400, chosen=set())
        holder = runs.acquire(engine)
        if holder is None:
            return switch_page(request, sess, from_id, to_id, error="switch.err.busy", status=409, chosen=ids)
        try:
            inv = load(with_dns=False)                        # the live state decides, not the preview
            if not inv.npm_ok:
                runs.release(engine, holder)
                return switch_page(request, sess, from_id, to_id, error="switch.err.npm", status=502, chosen=ids)
            own = own_names(request)
            plan = switch.build(inv, from_id, to_id, own, state.trust)
            if not plan.ok:
                runs.release(engine, holder)
                return switch_page(request, sess, from_id, to_id, error="switch.err.check", status=400, chosen=ids)
            by_id = {p.id: p for p in plan.hosts}
            if any(i not in by_id or not by_id[i].selectable for i in ids):
                runs.release(engine, holder)
                return switch_page(request, sess, from_id, to_id, error="switch.err.changed", status=409,
                                   chosen=ids)
            ordered = switch.ordered_selection([by_id[i] for i in ids], plan.target, own)
            steps = switch.steps_for(ordered, from_id, to_id)
            run_id = runs.start(engine, kind=runs.SWITCH, cert_from=from_id, cert_to=to_id,
                                cert_from_name=plan.source.npm.name or f"#{from_id}",
                                cert_to_name=plan.target.npm.name or f"#{to_id}", actor=sess[1].name,
                                hosts_planned=len(steps))
            runs.heartbeat(engine, holder, run_id)
        except Exception:
            runs.release(engine, holder)
            raise
        log.info("switch run %d started by %r: %d proxy hosts from certificate %d to %d", run_id, sess[1].name,
                 len(steps), from_id, to_id)
        sha = plan.target.info.sha256
        launch(run_id, holder, lambda: runner().execute(run_id, holder, steps, target_sha256=sha))
        return redirect(f"/runs/{run_id}")

    @app.get("/runs", response_class=HTMLResponse)
    def runs_page(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        with engine.connect() as conn:
            items = runs.recent(conn)
            busy = runs.lock_busy(conn)
            actions = certactions.recent(conn)
            stale = {a.id for a in certactions.unfinished(conn)}
            change_items = changes.recent(conn)
            stale_changes = {c.id for c in changes.unfinished(conn)}
        return render(request, "runs.html", {"runs": items, "busy": busy, "actions": actions, "stale": stale,
                                             "changes": change_items, "stale_changes": stale_changes,
                                             "change": change_from(request), "target": settings.rewrite_target},
                      sess=sess)

    def run_page(request: Request, sess, run_id: int, *, error: str | None = None, status: int = 200):
        with engine.connect() as conn:
            r = runs.get(conn, run_id)
            if r is None:
                return None
            rows = runs.hosts_of(conn, run_id)
            undos = runs.undos_of(conn, run_id)
            busy = runs.lock_busy(conn)
        live = r.status == runs.RUNNING and busy is not None
        undo = inv = None
        if (r.kind == runs.SWITCH and not live
                and any(x.status in (runs.OK, runs.PENDING, runs.ERROR) for x in rows)):
            inv = load(with_dns=False)
            if inv.npm_ok:
                undo = switch.build_undo(inv, r, rows, own_names(request), state.trust)
        return render(request, "run.html", {"run": r, "rows": rows, "undos": undos, "live": live, "busy": busy,
                                            "undo": undo, "inv": inv, "error": error}, sess=sess, status=status)

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_get(request: Request, run_id: int):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        page = run_page(request, sess, run_id) if 0 < run_id < 2**31 else None
        return page or PlainTextResponse(state.translator.t(lang_of(request), "error.not_found"), status_code=404)

    @app.post("/runs/{run_id}/undo", response_class=HTMLResponse)
    def run_undo(request: Request, run_id: int, csrf_token: str = Form("")):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), f"/runs/{run_id}/undo",
                                                            csrf_token):
            return forbidden(request)
        with engine.connect() as conn:
            original = runs.get(conn, run_id) if 0 < run_id < 2**31 else None
        if original is None or original.kind != runs.SWITCH:
            return PlainTextResponse(state.translator.t(lang_of(request), "error.not_found"), status_code=404)
        holder = runs.acquire(engine)
        if holder is None:
            return run_page(request, sess, run_id, error="switch.err.busy", status=409)
        try:
            with engine.connect() as conn:
                original = runs.get(conn, run_id)              # read again under the lock
                rows = runs.hosts_of(conn, run_id)
            # We hold the lock, so a run still marked `running` is dead (the process ended);
            # starting the undo marks it aborted. Its `pending` rows count as candidates.
            inv = load(with_dns=False)
            if not inv.npm_ok:
                runs.release(engine, holder)
                return run_page(request, sess, run_id, error="switch.err.npm", status=502)
            own = own_names(request)
            undo = switch.build_undo(inv, original, rows, own, state.trust)
            if not undo.ok:
                runs.release(engine, holder)
                return run_page(request, sess, run_id, error="undo.err.check", status=400)
            steps = switch.steps_for(undo.back, original.cert_to, original.cert_from)
            new_id = runs.start(engine, kind=runs.UNDO, cert_from=original.cert_to, cert_to=original.cert_from,
                                cert_from_name=original.cert_to_name, cert_to_name=original.cert_from_name,
                                actor=sess[1].name, hosts_planned=len(steps), undo_of=original.id)
            runs.heartbeat(engine, holder, new_id)
            for row, reason, params in undo.skip:
                runs.host_skipped(engine, new_id, row.npm_host_id, row.domains, original.cert_to, original.cert_from,
                                  reason, params)
        except Exception:
            runs.release(engine, holder)
            raise
        log.info("undo run %d of run %d started by %r: %d proxy hosts", new_id, run_id, sess[1].name, len(steps))
        sha = undo.plan.target.info.sha256
        launch(new_id, holder, lambda: runner().execute(new_id, holder, steps, target_sha256=sha,
                                                        undo_of=original.id))
        return redirect(f"/runs/{new_id}")

    @app.get("/setup", response_class=HTMLResponse)
    def setup_form(request: Request):
        if has_account():
            return redirect("/login")
        pre = pre_nonce(request)
        return render(request, "setup.html", {"name": settings.admin_user, "error": None}, pre=pre)

    @app.post("/setup", response_class=HTMLResponse)
    def setup_submit(request: Request, csrf_token: str = Form(""), code: str = Form(""),
                     name: str = Form(""), password: str = Form(""), confirm: str = Form("")):
        if has_account():
            return redirect("/login")
        pre = pre_nonce(request)
        if pre[1] or not same_origin(request) or not state.csrf.check(f"p:{pre[0]}", "/setup", csrf_token):
            return forbidden(request)
        ip = client_ip(request)
        name = name.strip()

        def again(error: str, status: int = 400, **params):
            return render(request, "setup.html", {"name": name, "error": error, "error_params": params},
                          status=status, pre=pre)

        wait = state.throttle.attempt(brake_key(ip))          # booked as a failure until it succeeds
        if wait > 0:
            return again("error.wait", 429, seconds=int(wait) + 1)
        if not auth.check_setup_code(code, state.setup_code):
            auth.log_failure(ip, "(setup)")
            return again("error.setup_code", 401)
        state.throttle.succeeded(brake_key(ip))               # right code: typos below cost no waiting
        if not USER_RE.match(name):
            return again("error.user_name")
        if password != confirm:
            return again("error.password_mismatch")
        try:
            pw_hash = auth.hash_password(password)
        except auth.AuthError:
            return again("error.password_short", min=auth.MIN_PASSWORD)
        try:
            with engine.begin() as conn:
                if auth.has_account(conn):
                    return redirect("/login")
                auth.create_account(conn, name, pw_hash)
        except IntegrityError:
            return redirect("/login")
        state.setup_code = None
        log.info("admin account %r created via setup", name)
        with engine.connect() as conn:
            acc = auth.get_account(conn, name)
        response = redirect("/")
        start_session(request, response, acc)
        return response

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        if not has_account():
            return redirect("/setup")
        if current(request) is not None:
            return redirect("/")
        return render(request, "login.html", {"name": "", "error": None}, pre=pre_nonce(request))

    @app.post("/login", response_class=HTMLResponse)
    def login_submit(request: Request, csrf_token: str = Form(""), name: str = Form(""), password: str = Form("")):
        pre = pre_nonce(request)
        if pre[1] or not same_origin(request) or not state.csrf.check(f"p:{pre[0]}", "/login", csrf_token):
            return forbidden(request)
        ip = client_ip(request)
        name = name.strip()[:64]
        keys = (brake_key(ip), f"user:{name.lower()}")
        wait = state.throttle.attempt(*keys)                # booked as a failure until it succeeds
        if wait > 0:
            return render(request, "login.html", {"name": name, "error": "error.wait",
                                                  "error_params": {"seconds": int(wait) + 1}}, status=429, pre=pre)
        with engine.connect() as conn:
            acc = auth.get_account(conn, name) if name else None
        if acc is None:
            auth.dummy_verify(password)
            ok = False
        else:
            ok = auth.verify_password(password, acc.password_hash)
        if not ok:
            auth.log_failure(ip, name)
            return render(request, "login.html", {"name": name, "error": "error.login"}, status=401, pre=pre)
        state.throttle.succeeded(*keys)
        response = redirect("/")
        start_session(request, response, acc)
        return response

    @app.post("/logout")
    def logout(request: Request, csrf_token: str = Form("")):
        """Sign-out ends every session of the account (generation + 1), so a copied
        cookie is worthless afterwards."""
        sess = current(request)
        if not same_origin(request):                  # also without a session: a foreign page
            return forbidden(request)                 # must not delete the cookie either
        if sess is not None:
            if not state.csrf.check(auth.session_binding(sess[0]), "/logout", csrf_token):
                return forbidden(request)
            with engine.begin() as conn:
                auth.end_sessions(conn, sess[1].name)
        response = redirect("/login")
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    def local_target(next_: str) -> str:
        """Only a path on this site; anything else (other host, scheme, backslash) goes to /."""
        target = next_ if next_.startswith("/") and not next_.startswith("//") and "\\" not in next_ else "/"
        return "/" if urlsplit(target).netloc else target

    def choice_cookie(request: Request, name: str, value: str, next_: str) -> Response:
        response = redirect(local_target(next_))
        response.set_cookie(name, value, max_age=365 * 86400, httponly=True, samesite="lax",
                            secure=secure_cookie(request), path="/")
        return response

    @app.get("/lang/{code}")
    def set_lang(request: Request, code: str, next: str = "/"):  # noqa: A002 - query name
        if code not in LANGS:
            return redirect(local_target(next))
        return choice_cookie(request, LANG_COOKIE, code, next)

    @app.get("/theme/{name}")
    def set_theme(request: Request, name: str, next: str = "/"):  # noqa: A002 - query name
        if name not in THEMES:
            return redirect(local_target(next))
        return choice_cookie(request, THEME_COOKIE, name, next)

    return app
