# SPDX-License-Identifier: GPL-3.0-or-later
"""The web application: first-start setup, sign-in, the read-only pages (overview, proxy
hosts, certificates, DNS comparison) and the connection test.

create_app() does the start-up work right away (database check or migration, admin from
the environment, application secret), so a broken configuration stops the container
before it listens.
"""

from __future__ import annotations

import logging
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError

from proxykeep import __version__, certs, dnscheck, inventory
from proxykeep.config import USER_RE, Settings
from proxykeep.db import migrate
from proxykeep.db.engine import make_engine
from proxykeep.providers import Check
from proxykeep.providers import npm as npm_provider
from proxykeep.providers.dns import adguard as adguard_provider
from proxykeep.resolver import Resolver
from proxykeep.web import auth
from proxykeep.web.i18n import LANGS, Translator, pick_lang
from proxykeep.web.security import SecurityHeaders, same_origin

log = logging.getLogger("proxykeep.web")

SESSION_COOKIE = "pk_session"
PRE_COOKIE = "pk_pre"
LANG_COOKIE = "pk_lang"
REFRESH_AFTER = 300          # re-issue the session cookie at most every 5 minutes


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
    npm_transport: httpx.BaseTransport | None = None
    dns_transport: httpx.BaseTransport | None = None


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
    with engine.connect() as conn:
        need_setup = not auth.has_account(conn)
    code = None
    if need_setup:
        code = auth.new_setup_code()
        log.warning("no admin account yet: open /setup in the browser and enter the setup code %s", code)
    return engine, code


def create_app(settings: Settings, engine: Engine | None = None, *,
               npm_transport: httpx.BaseTransport | None = None,
               dns_transport: httpx.BaseTransport | None = None, resolver: Resolver | None = None) -> FastAPI:
    engine, code = _startup(settings, engine)
    secret = auth.load_app_secret(settings.app_secret, settings.data_dir)
    state = State(
        settings=settings, engine=engine,
        signer=auth.SessionSigner(auth.derive_key(secret, "session"), settings.session_idle_hours * 3600,
                                  settings.session_max_days * 86400),
        csrf=auth.CsrfTokens(auth.derive_key(secret, "csrf")),
        throttle=auth.Throttle(), translator=Translator(), setup_code=code,
        tokens=npm_provider.TokenCache(), resolver=resolver or Resolver(),
        npm_transport=npm_transport, dns_transport=dns_transport)
    zone = ZoneInfo(settings.tz)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        engine.dispose()

    app = FastAPI(title="ProxyKeep", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    app.state.pk = state
    app.add_middleware(SecurityHeaders)
    static_dir = resources.files("proxykeep.web") / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    templates = Jinja2Templates(directory=str(resources.files("proxykeep.web") / "templates"))

    # --- helpers ---------------------------------------------------------------------------

    def lang_of(request: Request) -> str:
        return pick_lang(request.cookies.get(LANG_COOKIE), request.headers.get("accept-language"))

    def secure_cookie(request: Request) -> bool:
        mode = settings.cookie_secure
        return mode == "true" or (mode == "auto" and request.url.scheme == "https")

    def set_cookie(request: Request, response: Response, name: str, value: str, max_age: int | None) -> None:
        response.set_cookie(name, value, max_age=max_age, httponly=True, samesite="strict",
                            secure=secure_cookie(request), path="/")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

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
            return {k: fmt_date(v) if isinstance(v, datetime) else v for k, v in params.items()}

        base = {"t": t, "lang": lang, "langs": LANGS, "csrf_for": csrf_for, "version": __version__,
                "user": sess[1].name if sess else None, "path": request.url.path,
                "min_password": auth.MIN_PASSWORD, "fmt_date": fmt_date, "fmt_time": fmt_time,
                "err_text": err_text, "tr_params": tr_params, "light": certs.light,
                "levels": dnscheck.CATEGORIES, "now": datetime.now(UTC)}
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

    def summary() -> dict:
        backend = engine.dialect.name
        have, want = migrate.status(engine)
        return {
            "npm_url": settings.npm_url, "npm_user": settings.npm_user, "npm_configured": settings.npm_configured,
            "dns_provider": settings.dns_provider, "adguard_url": settings.adguard_url,
            "adguard_user": settings.adguard_user, "adguard_configured": settings.adguard_configured,
            "domains": settings.domains, "rewrite_target": settings.rewrite_target,
            "db_backend": "MySQL" if backend == "mysql" else "SQLite", "schema": have, "schema_latest": want,
        }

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
        return render(request, "overview.html", {"inv": inv, "cmp": cmp, "findings": inventory.findings(inv, cmp),
                                                 "dns_provider": settings.dns_provider}, sess=sess)

    @app.get("/hosts", response_class=HTMLResponse)
    def hosts_page(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        inv = load()
        cmp = cached_comparison(inv)
        return render(request, "hosts.html", {"inv": inv, "dns": cmp.by_domain() if cmp else {}}, sess=sess)

    @app.get("/certificates", response_class=HTMLResponse)
    def certificates_page(request: Request):
        sess = current(request)
        if sess is None:
            return redirect("/login")
        return render(request, "certificates.html", {"inv": load(with_dns=False)}, sess=sess)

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
                                            "dns_provider": settings.dns_provider}, sess=sess)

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
                                         verify=settings.npm_tls_verify, transport=state.npm_transport)
        else:
            checks.append(Check("npm", "config", "unknown", "detail.not_configured"))
        if settings.dns_provider == "none":
            checks.append(Check("dns", "config", "unknown", "detail.dns.disabled"))
        elif settings.adguard_configured:
            checks += adguard_provider.check(settings.adguard_url, settings.adguard_user, settings.adguard_password,
                                             settings.rewrite_target, verify=settings.adguard_tls_verify,
                                             transport=state.dns_transport)
        else:
            checks.append(Check("dns", "config", "unknown", "detail.not_configured"))
        return render(request, "connection.html", {"s": summary(), "checks": checks}, sess=sess)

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

        wait = state.throttle.attempt(f"ip:{ip}")          # booked as a failure until it succeeds
        if wait > 0:
            return again("error.wait", 429, seconds=int(wait) + 1)
        if not auth.check_setup_code(code, state.setup_code):
            auth.log_failure(ip, "(setup)")
            return again("error.setup_code", 401)
        state.throttle.succeeded(f"ip:{ip}")               # right code: typos below cost no waiting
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
        keys = (f"ip:{ip}", f"user:{name.lower()}")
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
        if sess is not None:
            if not same_origin(request) or not state.csrf.check(auth.session_binding(sess[0]), "/logout",
                                                                csrf_token):
                return forbidden(request)
            with engine.begin() as conn:
                auth.end_sessions(conn, sess[1].name)
        response = redirect("/login")
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    @app.get("/lang/{code}")
    def set_lang(request: Request, code: str, next: str = "/"):  # noqa: A002 - query name
        target = next if next.startswith("/") and not next.startswith("//") and "\\" not in next else "/"
        if urlsplit(target).netloc:
            target = "/"
        response = redirect(target)
        if code in LANGS:
            response.set_cookie(LANG_COOKIE, code, max_age=365 * 86400, httponly=True, samesite="lax",
                                secure=secure_cookie(request), path="/")
        return response

    return app
