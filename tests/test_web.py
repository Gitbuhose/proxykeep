# SPDX-License-Identifier: GPL-3.0-or-later
"""The web application against SQLite and MySQL: setup, sign-in, CSRF and origin checks,
security headers, connection test."""

import logging
import re

from proxykeep import __version__
from proxykeep.db import migrate
from proxykeep.web import auth
from proxykeep.web.app import create_app, static_url

from fakes.adguard import FakeAdGuard
from fakes.npm import SECRET_IN_BODY, TOKEN, FakeNpm
from webhelp import ORIGIN, PASSWORD, login, make_client, setup_account, token


def test_healthz_needs_no_sign_in_and_says_nothing(settings_factory):
    c = make_client(settings_factory())
    r = c.get("/healthz")
    assert r.status_code == 200 and r.text == "ok"


def test_first_start_goes_to_setup_then_login(settings_factory, caplog):
    caplog.set_level(logging.WARNING, logger="proxykeep.web")
    c = make_client(settings_factory())
    code = c.app.state.pk.setup_code
    assert code and code in caplog.text                      # the code is in the container log
    assert c.get("/").headers["location"] == "/setup"
    assert c.get("/login").headers["location"] == "/setup"
    r = setup_account(c)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert c.get("/").status_code == 200                     # signed in right after setup
    assert c.app.state.pk.setup_code is None
    assert c.get("/setup").headers["location"] == "/login"


def test_setup_with_wrong_code_is_refused(settings_factory, caplog):
    caplog.set_level(logging.WARNING, logger="proxykeep.auth")
    c = make_client(settings_factory())
    page = c.get("/setup")
    r = c.post("/setup", data={"csrf_token": token(page.text, "/setup"), "code": "0000-0000-0000",
                               "name": "admin", "password": PASSWORD, "confirm": PASSWORD})
    assert r.status_code == 401
    assert 'login failed from=testclient user="(setup)"' in caplog.text
    with c.app.state.pk.engine.connect() as conn:
        assert not auth.has_account(conn)


def test_setup_validates_input(settings_factory):
    c = make_client(settings_factory())
    page = c.get("/setup")
    code = c.app.state.pk.setup_code
    tok = token(page.text, "/setup")
    for data, status in (({"name": "bad name", "password": PASSWORD, "confirm": PASSWORD}, 400),
                         ({"name": "admin", "password": PASSWORD, "confirm": PASSWORD + "x"}, 400),
                         ({"name": "admin", "password": "short", "confirm": "short"}, 400)):
        r = c.post("/setup", data={"csrf_token": tok, "code": code, **data})
        assert r.status_code == status


def test_login_logout_and_wrong_password(settings_factory, caplog):
    caplog.set_level(logging.WARNING, logger="proxykeep.auth")
    c = make_client(settings_factory())
    setup_account(c)
    c.cookies.clear()
    assert c.get("/").headers["location"] == "/login"
    r = login(c, password="wrong-password-123")
    assert r.status_code == 401 and "wrong" in r.text.lower()
    assert 'proxykeep: login failed from=testclient user="admin"' in caplog.text
    r = login(c)
    assert r.status_code == 303 and r.headers["location"] == "/"
    cookie = r.cookies.get("pk_session")
    assert cookie
    set_cookie = r.headers["set-cookie"].lower()
    assert "httponly" in set_cookie and "samesite=strict" in set_cookie
    page = c.get("/")
    assert page.status_code == 200
    r = c.post("/logout", data={"csrf_token": token(page.text, "/logout")})
    assert r.headers["location"] == "/login"
    assert c.get("/").headers["location"] == "/login"


def test_logout_ends_copied_sessions(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    copied = c.cookies.get("pk_session")
    page = c.get("/")
    c.post("/logout", data={"csrf_token": token(page.text, "/logout")})
    c.cookies.set("pk_session", copied)
    assert c.get("/").headers["location"] == "/login"


def test_env_hash_warns_about_other_accounts(settings_factory, caplog):
    c = make_client(settings_factory())
    setup_account(c)
    caplog.set_level(logging.WARNING, logger="proxykeep.web")
    make_client(settings_factory(ADMIN_USER="ops", ADMIN_PASSWORD_HASH=auth.hash_password(PASSWORD)),
                engine=c.app.state.pk.engine)
    assert "these accounts can still sign in: admin" in caplog.text


def test_throttle_after_failures(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    c.cookies.clear()
    codes = [login(c, password=f"wrong-password-{i}").status_code for i in range(4)]
    assert codes == [401, 401, 401, 429]
    assert login(c).status_code == 429                      # even the right password waits


def test_unknown_user_looks_like_wrong_password(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    c.cookies.clear()
    r = login(c, name="nobody")
    assert r.status_code == 401


def test_post_without_or_with_foreign_origin_is_refused(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    page = c.get("/connection")
    tok = token(page.text, "/connection")
    del c.headers["Origin"]
    assert c.post("/connection", data={"csrf_token": tok}).status_code == 403
    evil = {"Origin": "http://evil.example.org"}
    assert c.post("/connection", data={"csrf_token": tok}, headers=evil).status_code == 403
    assert c.post("/connection", data={"csrf_token": tok}, headers={"Referer": f"{ORIGIN}/"}).status_code == 200
    assert c.post("/connection", data={"csrf_token": tok}, headers={"Origin": ORIGIN}).status_code == 200


def test_csrf_token_is_per_form(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    page = c.get("/connection")
    assert c.post("/connection", data={"csrf_token": token(page.text, "/logout")}).status_code == 403
    assert c.post("/connection", data={}).status_code == 403
    assert c.post("/connection", data={"csrf_token": token(page.text, "/connection")}).status_code == 200


def test_login_form_needs_its_cookie(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    c.cookies.clear()
    page = c.get("/login")
    tok = token(page.text, "/login")
    c.cookies.clear()
    r = c.post("/login", data={"csrf_token": tok, "name": "admin", "password": PASSWORD})
    assert r.status_code == 403


def test_new_password_ends_sessions(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    assert c.get("/").status_code == 200
    with c.app.state.pk.engine.begin() as conn:
        auth.set_password_hash(conn, "admin", auth.hash_password("another-long-password"))
    assert c.get("/").headers["location"] == "/login"


def test_security_headers_everywhere(settings_factory):
    c = make_client(settings_factory())
    for path in ("/healthz", "/setup", "/static/proxykeep.css", "/nope"):
        r = c.get(path)
        csp = r.headers["content-security-policy"]
        assert "'unsafe-inline'" not in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
    assert c.get("/setup").headers["cache-control"] == "no-store"
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert c.get(path).status_code == 404


def _has_headers(r) -> bool:
    return ("frame-ancestors 'none'" in r.headers.get("content-security-policy", "")
            and r.headers.get("x-frame-options") == "DENY" and r.headers.get("x-content-type-options") == "nosniff")


def test_security_headers_on_error_answers(settings_factory):
    """Also the answers that come from outside the routes: TrustedHostMiddleware's 400,
    Starlette's 500 for an unhandled exception, and every answer of BodyLimit."""
    from fastapi.testclient import TestClient
    app = create_app(settings_factory(ALLOWED_HOSTS="pk.example.org"))

    @app.get("/boom")
    def boom():
        raise RuntimeError("boom")

    c = TestClient(app, base_url="http://pk.example.org", raise_server_exceptions=False, follow_redirects=False)
    r = c.get("/boom")
    assert r.status_code == 500 and _has_headers(r) and r.headers["cache-control"] == "no-store"
    r = c.get("/setup", headers={"Host": "evil.example.org"})
    assert r.status_code == 400 and _has_headers(r) and r.headers["cache-control"] == "no-store"
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    for r, status in ((c.post("/login", content=b"a" * (65 * 1024), headers=form), 413),
                      (c.post("/login", content=b"a=1", headers={"Content-Type": "text/plain"}), 415),
                      (c.post("/login", content=b"a=1", headers={**form, "Content-Length": "x"}), 400)):
        assert r.status_code == status and _has_headers(r) and r.headers["cache-control"] == "no-store", status


def test_logout_needs_own_origin_even_without_session(settings_factory):
    """A foreign page must not be able to delete the session cookie: SameSite keeps the
    cookie away, so the request arrives without a session."""
    c = make_client(settings_factory())
    setup_account(c)
    c.cookies.clear()
    r = c.post("/logout", headers={"Origin": "http://evil.example.org"})
    assert r.status_code == 403 and "set-cookie" not in r.headers
    r = c.post("/logout")                                    # own page, session already gone
    assert r.status_code == 303 and r.headers["location"] == "/login" and "pk_session" in r.headers["set-cookie"]


def test_static_files_and_logo(settings_factory):
    c = make_client(settings_factory())
    for path in ("/static/vendor/bootstrap-5.3.9.min.css", "/static/vendor/bootstrap-5.3.9.bundle.min.js",
                 "/static/logo.svg", "/static/proxykeep.js",
                 "/static/fonts/bricolage-grotesque-latin-700-normal.woff2"):
        assert c.get(path).status_code == 200, path
    # every font the stylesheet names is shipped
    css = c.get("/static/proxykeep.css").text
    fonts = re.findall(r'url\("(fonts/[^"]+)"\)', css)
    assert len(fonts) == 16
    for path in fonts:
        r = c.get("/static/" + path)
        assert r.status_code == 200 and r.content[:4] == b"wOF2", path


def test_static_files_get_a_new_address_with_an_update(settings_factory):
    """Otherwise a browser keeps the stylesheet of the previous release until a forced reload."""
    c = make_client(settings_factory())
    r = c.get("/setup")
    assert r.headers["cache-control"] == "no-store"          # so the page always names the current files
    refs = re.findall(r'(?:href|src)="(/static/[^"]+)"', r.text)
    assert len(refs) == 5
    for ref in refs:
        assert c.get(ref).status_code == 200, ref
        if not re.match(r"/static/vendor/[a-z]+-\d+\.\d+\.\d+\.", ref):
            assert re.fullmatch(rf"/static/[a-z]+\.(css|js|svg)\?v={re.escape(__version__)}-[0-9a-f]{{12}}", ref), ref


def test_static_address_follows_version_and_content(tmp_path, monkeypatch):
    css = tmp_path / "proxykeep.css"
    css.write_text("a {}")
    first = static_url(tmp_path, "proxykeep.css")
    assert static_url(tmp_path, "proxykeep.css") == first
    css.write_text("b {}")                                   # same version, other content: an image from `main`
    second = static_url(tmp_path, "proxykeep.css")
    monkeypatch.setattr("proxykeep.web.app.__version__", "9.9.9")
    third = static_url(tmp_path, "proxykeep.css")
    assert len({first, second, third}) == 3 and "?v=9.9.9-" in third


def test_language_switch(settings_factory):
    c = make_client(settings_factory())
    assert "First start" in c.get("/setup").text
    assert "Erster Start" in c.get("/setup", headers={"Accept-Language": "de-DE,de;q=0.9"}).text
    r = c.get("/lang/de?next=/setup")
    assert r.headers["location"] == "/setup"
    assert "Erster Start" in c.get("/setup").text
    for evil in ("//evil.example.org", "https://evil.example.org", "/\\evil.example.org"):
        assert c.get("/lang/en", params={"next": evil}).headers["location"] == "/"


def test_theme_switch(settings_factory):
    c = make_client(settings_factory())
    html = c.get("/setup").text
    assert 'data-pk-theme="blueprint"' in html and 'data-bs-theme="light"' in html      # default
    assert 'href="/theme/vault?next=/setup"' in html
    r = c.get("/theme/vault?next=/setup")
    assert r.status_code == 303 and r.headers["location"] == "/setup"
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("pk_theme=vault;") and "HttpOnly" in cookie and "samesite=lax" in cookie.lower()
    html = c.get("/setup").text
    assert 'data-pk-theme="vault"' in html and 'data-bs-theme="dark"' in html
    assert 'aria-current="true">Vault</a>' in html
    c.get("/theme/stamp")
    assert 'data-pk-theme="stamp"' in c.get("/setup").text
    r = c.get("/theme/neon?next=/setup")                     # unknown: nothing set, back to the page
    assert r.headers["location"] == "/setup" and "set-cookie" not in r.headers
    assert 'data-pk-theme="stamp"' in c.get("/setup").text
    c.cookies.set("pk_theme", '"><script>')                  # a forged cookie falls back to the default
    html = c.get("/setup").text
    assert 'data-pk-theme="blueprint"' in html and "<script>" not in html.split("</head>")[1]
    for evil in ("//evil.example.org", "https://evil.example.org", "/\\evil.example.org", "/\t/evil.example.org"):
        assert c.get("/theme/vault", params={"next": evil}).headers["location"] == "/"
    c.cookies.set("pk_lang", "de")
    assert ">Tresor</a>" in c.get("/setup").text


def test_theme_cookie_is_secure_with_cookie_secure_true(settings_factory):
    c = make_client(settings_factory(COOKIE_SECURE="true"))
    assert "Secure" in c.get("/theme/stamp").headers["set-cookie"]


def test_stylesheet_theme_rules(settings_factory):
    # cheap guards for rules that only a browser shows, so no test can render them
    css = make_client(settings_factory()).get("/static/proxykeep.css").text
    for theme, scheme in (("blueprint", "light"), ("vault", "dark"), ("stamp", "light")):
        block = css.split(f'[data-pk-theme="{theme}"] {{', 1)[1].split("}", 1)[0]
        assert f"color-scheme: {scheme};" in block, theme
    # the word "expired" must win over Stamp's big figures: same specificity, so it comes later
    stamp = '[data-pk-theme="stamp"] .pk-figure'
    assert css.index(stamp + ".pk-figure-word") > css.index(stamp + " {")
    assert "position: sticky" in css.split('[data-pk-theme="vault"] .pk-top { grid-column: 1;', 1)[1].split("}", 1)[0]


def test_light_or_dark_comes_only_from_the_theme(settings_factory):
    # the script must not overwrite the server's data-bs-theme with the system setting
    js = make_client(settings_factory()).get("/static/proxykeep.js").text
    assert "data-bs-theme" not in js and "prefers-color-scheme" not in js


def test_unknown_language_sets_nothing(settings_factory):
    c = make_client(settings_factory())
    r = c.get("/lang/xx?next=/setup")
    assert r.headers["location"] == "/setup" and "set-cookie" not in r.headers


def test_env_admin_hash_replaces_setup(settings_factory):
    s = settings_factory(ADMIN_USER="chef", ADMIN_PASSWORD_HASH=auth.hash_password(PASSWORD))
    c = make_client(s)
    assert c.app.state.pk.setup_code is None
    assert c.get("/").headers["location"] == "/login"
    assert login(c, name="chef").status_code == 303


def test_db_migrate_off_refuses_empty_database(settings_factory):
    import pytest
    with pytest.raises(migrate.SchemaOutdated):
        make_client(settings_factory(DB_MIGRATE="off"))


def _signed_in(settings_factory, **kw):
    npm, ag = FakeNpm(), FakeAdGuard()
    env = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": npm.user, "NPM_PASSWORD": npm.password,
           "ADGUARD_URL": "http://dns.example.org", "ADGUARD_USER": ag.user, "ADGUARD_PASSWORD": ag.password,
           "DOMAINS": "example.org", **kw}
    c = make_client(settings_factory(**env), npm_transport=npm.transport(), dns_transport=ag.transport())
    setup_account(c)
    return c, npm, ag


def test_connection_test_all_fine(settings_factory):
    c, npm, _ = _signed_in(settings_factory)
    page = c.get("/connection")
    assert "npm.example.org:81" in page.text
    r = c.post("/connection", data={"csrf_token": token(page.text, "/connection")})
    assert r.status_code == 200
    assert r.text.count("pk-state-ok") == 7, r.text
    assert "2.17.1" in r.text and "npm.example.org → 192.0.2.10" in r.text
    assert TOKEN not in r.text


def test_connection_test_wrong_password_shows_no_body(settings_factory, caplog):
    caplog.set_level(logging.DEBUG)
    c, npm, _ = _signed_in(settings_factory, NPM_PASSWORD="wrong-password-xyz")
    page = c.get("/connection")
    r = c.post("/connection", data={"csrf_token": token(page.text, "/connection")})
    assert "pk-state-fail" in r.text and "HTTP 400" in r.text and "Sign-in refused" in r.text
    assert "Unexpected answer" not in r.text
    assert SECRET_IN_BODY not in r.text and SECRET_IN_BODY not in caplog.text
    assert "wrong-password-xyz" not in caplog.text


def test_connection_test_not_configured(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    page = c.get("/connection")
    r = c.post("/connection", data={"csrf_token": token(page.text, "/connection")})
    assert r.text.count("pk-state-unknown") == 2


def test_early_version_notice(settings_factory):
    c = make_client(settings_factory(DNS_PROVIDER="none"))
    assert "· early version" in c.get("/setup").text            # footer, also before signing in
    setup_account(c)
    page = c.get("/").text
    assert 'id="early"' in page and "Early version." in page
    de = c.get("/", headers={"Accept-Language": "de-DE,de;q=0.9"}).text
    assert "Frühe Version." in de and "· frühe Version" in de
