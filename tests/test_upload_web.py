# SPDX-License-Identifier: GPL-3.0-or-later
"""Upload and clean-up through the web interface, against SQLite and MySQL: the form,
the body rules (encoding, size, fields, form token), the way through NPM with every
failure after the entry was created, deleting expired certificates, the log on /runs and
the hint on the overview – and that the private key shows up nowhere."""

import logging
import re

import pytest
from sqlalchemy import insert, select, text

from proxykeep import certactions
from proxykeep.db.engine import utcnow
from proxykeep.db.tables import cert_action
from proxykeep.providers.npm import NpmClient

import scenario
from certgen import CLIENT, chain_pem, key_pem, leaf, pem, root_pem, used_leaf
from conftest import ALL_TABLES
from fakes.npm import SECRET_IN_BODY
from switchhelp import FakeProbe, trust
from webhelp import ORIGIN, make_client, setup_account, token

ENV = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org", "NPM_PASSWORD": "npm-password-123",
       "DNS_PROVIDER": "none", "DOMAINS": "example.org"}
KEY = key_pem("rsa")
# one line from the middle of the key: if it shows up anywhere, the key leaked
KEY_LINE = KEY.splitlines()[5]


@pytest.fixture
def site(settings_factory):
    npm = scenario.npm()
    c = make_client(settings_factory(**ENV), npm_transport=npm.transport(), trust=trust(), spawn=lambda w: w(),
                    probe=FakeProbe(npm), sleep=lambda s: None)
    setup_account(c)
    return c, npm


def form(c, **fields):
    page = c.get("/certificates").text
    data = {"csrf_token": token(page, "/certificates/upload"), "name": "", "certificate": pem(leaf(days_left=150)),
            "chain": chain_pem(), "key": KEY}
    data.update(fields)
    return data


def post(c, data, **kw):
    return c.post("/certificates/upload", data=data, **kw)


def actions(c):
    with c.app.state.pk.engine.connect() as conn:
        return certactions.recent(conn)


def test_pages_need_sign_in(settings_factory):
    c = make_client(settings_factory(**ENV), trust=trust())
    setup_account(c)
    c.cookies.clear()
    assert c.post("/certificates/upload", data={}).headers["location"] == "/login"
    assert c.post("/certificates/25/delete", data={}).headers["location"] == "/login"


def test_form(site):
    c, _ = site
    html = c.get("/certificates").text
    assert 'action="/certificates/upload" autocomplete="off"' in html
    assert re.search(r'<textarea[^>]*name="key"[^>]*></textarea>', html)
    assert re.search(r'<input class="form-control form-control-sm pk-file" type="file" id="up-key-file" '
                     r'data-pk-pem-file="key"', html)
    assert 'type="file" name=' not in html                    # file inputs are never sent


def test_upload_goes_to_the_preview(site):
    c, npm = site
    lf = leaf(days_left=150)
    r = post(c, form(c, certificate=pem(lf) + chain_pem() + root_pem(), chain="", name="ACME Dec 2026"))
    assert r.status_code == 303, r.text
    a = actions(c)[0]
    assert r.headers["location"] == f"/switch?from=26&to=100&upload={a.id}"
    assert (a.kind, a.status, a.npm_cert_id, a.name, a.message) == ("upload", "ok", 100, "ACME Dec 2026",
                                                                   "upload.msg.ok")
    assert a.params["hints"] == [{"key": "root_dropped", "params": {}}]
    created = npm.find_cert(100)
    assert created["nice_name"] == "ACME Dec 2026" and created["provider"] == "other"
    assert created["meta"] == {"certificate": pem(lf), "intermediate_certificate": chain_pem()}
    assert npm.uploads == [{"certificate": ("certificate.pem", "application/x-pem-file"),
                            "certificate_key": ("certificate_key.pem", "application/x-pem-file"),
                            "intermediate_certificate": ("intermediate_certificate.pem", "application/x-pem-file")}]
    assert npm.keys == [KEY]
    page = c.get(r.headers["location"]).text
    assert 'id="sw-uploaded"' in page and "ACME Dec 2026 (#100)" in page and 'id="sw-ok"' in page
    assert npm.puts == []                                      # nothing switched yet


def test_hints_do_not_stop_the_upload(site):
    c, npm = site
    r = post(c, form(c, certificate=pem(leaf(days_left=30))))
    assert r.status_code == 303
    page = c.get(r.headers["location"]).text
    assert "Not valid longer than the main certificate" in page and 'id="sw-problems"' in page


def test_without_a_main_certificate_back_to_the_list(settings_factory):
    npm = scenario.npm()
    for h in npm.hosts:
        h["certificate_id"] = 0
    c = make_client(settings_factory(**ENV), npm_transport=npm.transport(), trust=trust())
    setup_account(c)
    r = post(c, form(c))
    assert r.status_code == 303 and r.headers["location"].startswith("/certificates?action=")
    assert "Uploaded as #100." in c.get(r.headers["location"]).text


def test_problems_come_back_without_the_key(site):
    c, npm = site
    r = post(c, form(c, key=key_pem("ec"), certificate=pem(leaf(days_left=150)) + KEY))
    assert r.status_code == 400
    assert 'id="upload-problems"' in r.text and "does not belong to the certificate" in r.text
    assert "A private key is in the certificate or chain field" in r.text
    assert KEY_LINE not in r.text and "PRIVATE KEY" not in r.text
    assert "<details class=\"card mb-3\" open" in r.text
    assert npm.calls.count("POST /api/nginx/certificates") == 0 and actions(c) == []


def test_certificate_for_clients_only_never_reaches_npm(site):
    c, npm = site
    r = post(c, form(c, certificate=pem(used_leaf([CLIENT], None, days_left=150))))
    assert r.status_code == 400 and 'id="upload-problems"' in r.text and "not one for servers" in r.text
    assert KEY_LINE not in r.text
    assert npm.calls.count("POST /api/nginx/certificates") == 0 and npm.keys == [] and actions(c) == []


@pytest.mark.parametrize("case", ["refused", "refused_and_stuck", "read_back", "mismatch", "exception",
                                  "log_fails"])
def test_failures_after_creating_remove_the_entry(site, monkeypatch, caplog, case):
    c, npm = site
    caplog.set_level(logging.DEBUG)
    if case.startswith("refused"):
        npm.upload_fail = 400
    if case == "refused_and_stuck":
        npm.delete_fail = 500
    if case == "read_back":
        npm.get_cert_fail.add(100)
    if case == "mismatch":
        npm.mangle_chain = True
    if case == "exception":
        def boom(*a, **kw):
            raise RuntimeError(KEY_LINE)                       # even an exception text with the key stays out
        monkeypatch.setattr(NpmClient, "upload_certificate", boom)
    if case == "log_fails":
        def boom(*a, **kw):
            raise RuntimeError("database gone")
        monkeypatch.setattr(certactions, "set_npm_id", boom)
    r = post(c, form(c))
    assert r.status_code == 502
    a = actions(c)[0]
    want = {"refused": "upload.msg.refused", "refused_and_stuck": "upload.msg.refused",
            "read_back": "upload.msg.read_back", "mismatch": "upload.msg.mismatch",
            "exception": "upload.msg.refused", "log_fails": "upload.msg.refused"}[case]
    assert a.status == "error" and a.message == want
    if case == "refused_and_stuck":
        assert a.params["cleanup"] == "failed" and npm.find_cert(100) is not None
        assert "Entry #100 could not be removed: delete it in NPM by hand." in r.text
    else:
        assert a.params["cleanup"] == "removed" and npm.deleted == [100] and npm.find_cert(100) is None
        assert "Entry #100 was removed again." in r.text
    assert SECRET_IN_BODY not in r.text and KEY_LINE not in r.text
    logged = "\n".join(f"{x.getMessage()} {x.exc_text or ''}" for x in caplog.records)
    assert KEY_LINE not in logged and KEY_LINE not in _everything_in_the_database(c.app.state.pk.engine)
    files_left = case in ("read_back", "mismatch")            # NPM had written the files
    assert ("/data/custom_ssl/npm-100/" in r.text) is files_left
    if case == "log_fails":
        assert a.npm_cert_id is None                            # the id never reached the log, the entry is gone


def test_the_upload_answer_is_never_decoded(site, monkeypatch):
    """NPM's answer to the upload holds the key: it must not even be parsed."""
    import httpx
    c, npm = site
    decoded = []
    real = httpx.Response.json

    def spy(self, **kw):
        decoded.append(self.request.url.path)
        return real(self, **kw)
    monkeypatch.setattr(httpx.Response, "json", spy)
    assert post(c, form(c)).status_code == 303
    assert "/api/nginx/certificates/100/upload" not in decoded
    assert "/api/nginx/certificates/100" in decoded           # the read-back is (it holds no key)


def test_create_fails(site):
    c, npm = site
    npm.create_fail = 500
    r = post(c, form(c))
    assert r.status_code == 502 and "NPM did not create the entry" in r.text
    a = actions(c)[0]
    assert (a.status, a.npm_cert_id, a.params["error"], a.params["status"]) == ("error", None, "http", 500)
    assert npm.deleted == [] and npm.keys == []


def test_body_rules(site):
    c, npm = site
    data = form(c)
    r = c.post("/certificates/upload", files={"key": ("k.pem", KEY.encode())}, data={"csrf_token": data["csrf_token"]})
    assert r.status_code == 415
    big = {**data, "chain": "A" * (600 * 1024)}
    assert post(c, big).status_code == 413
    chunks = (b"chain=" + b"A" * 1024 for _ in range(600))                 # no Content-Length: counted while read
    r = c.post("/certificates/upload", content=chunks, headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    r = c.post("/certificates/upload", content="name=a&name=b",
               headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400
    assert post(c, {**data, "extra": "1"}).status_code == 400
    assert post(c, {**data, "csrf_token": "wrong"}).status_code == 403
    del c.headers["Origin"]
    assert post(c, data).status_code == 403
    c.headers["Origin"] = ORIGIN
    assert npm.calls.count("POST /api/nginx/certificates") == 0


def test_big_body_only_with_signed_session(site):
    """Without a signed session cookie the upload path gets the limit of a plain form, so
    nobody can make ProxyKeep buffer 1 MiB per connection before signing in."""
    c, npm = site
    data = form(c)
    big = {**data, "chain": "A" * (100 * 1024)}
    session = c.cookies.get("pk_session")
    c.cookies.delete("pk_session")
    r = post(c, big)
    assert r.status_code == 413 and r.text == "Content Too Large"     # BodyLimit's answer, before the route
    c.cookies.set("pk_session", session[:-2] + ("AA" if not session.endswith("AA") else "BB"))
    assert post(c, big).status_code == 413                             # a forged signature does not count
    c.cookies.set("pk_session", session)
    r = post(c, big)
    assert r.status_code == 400 and "Content Too Large" not in r.text  # reaches the route (chain is no PEM)
    assert npm.calls.count("POST /api/nginx/certificates") == 0


def test_npm_away(site):
    c, npm = site
    data = form(c)
    npm.fail["/api/nginx/certificates"] = 500
    r = post(c, data)
    assert r.status_code == 502 and "NPM cannot be reached" in r.text and KEY_LINE not in r.text


def _everything_in_the_database(engine) -> str:
    out = []
    with engine.connect() as conn:
        for t in ALL_TABLES:
            for row in conn.execute(text(f"SELECT * FROM {t}")):
                out.append(repr(tuple(row)))
    return "\n".join(out)


def test_starlettes_form_parser_is_never_used(site, monkeypatch):
    """Starlette's multipart parser may spool parts to a temporary file: the upload route
    must not call it, for neither encoding."""
    from starlette.requests import Request
    c, npm = site
    data = form(c)

    async def no_form(self, *a, **kw):
        raise AssertionError("Request.form() called")
    monkeypatch.setattr(Request, "form", no_form)
    assert post(c, data).status_code == 303
    r = c.post("/certificates/upload", files={"key": ("k.pem", KEY.encode())}, data={"csrf_token": data["csrf_token"]})
    assert r.status_code == 415


def test_the_key_shows_up_nowhere(site, caplog):
    c, npm = site
    caplog.set_level(logging.DEBUG)
    answers = [post(c, form(c, name="first")), ]
    npm.upload_fail = 400
    answers.append(post(c, form(c, name="second")))
    npm.upload_fail = None
    answers.append(post(c, form(c, key=KEY + KEY, name="third")))       # refused by the check
    for path in ("/certificates", "/runs", "/", answers[0].headers["location"]):
        answers.append(c.get(path))
    assert len(npm.keys) == 2                                            # it did reach NPM, twice
    for r in answers:
        assert KEY_LINE not in r.text and "PRIVATE KEY" not in r.text
    logged = "\n".join(f"{r.getMessage()} {r.args!r} {r.exc_text or ''}" for r in caplog.records)
    assert KEY_LINE not in logged and "PRIVATE KEY" not in logged
    assert KEY_LINE not in _everything_in_the_database(c.app.state.pk.engine)
    db_url = c.app.state.pk.settings.database_url
    if db_url.startswith("sqlite:///"):
        raw = open(db_url[len("sqlite:///"):], "rb").read()
        assert KEY_LINE.encode() not in raw


# --- clean-up -----------------------------------------------------------------------------------

def delete(c, cid):
    page = c.get("/certificates").text
    tok = token(page, f"/certificates/{cid}/delete")
    return c.post(f"/certificates/{cid}/delete", data={"csrf_token": tok})


def delete_buttons(html):
    return sorted(int(x) for x in re.findall(r'action="/certificates/(\d+)/delete"', html))


def test_only_expired_unused_own_certificates_can_go(site):
    c, npm = site
    npm.cert(31, "le", pem(leaf(("le.example.org",), days_left=-5)), chain_pem())["provider"] = "letsencrypt"
    npm.cert(32, "old-in-use", pem(leaf(days_left=-3)), chain_pem())
    npm.host(12, ["old.example.org"], cert=32)
    assert delete_buttons(c.get("/certificates").text) == [25]
    r = delete(c, 25)
    assert r.status_code == 303 and npm.deleted == [25]
    page = c.get(r.headers["location"]).text
    assert "Certificate #25 deleted." in page and "/data/custom_ssl/npm-25/" in page
    a = actions(c)[0]
    assert (a.kind, a.status, a.npm_cert_id, a.name) == ("delete", "ok", 25, "example.org_2025")


@pytest.mark.parametrize("cid,why", [(26, "still valid"), (30, "still valid"), (29, "cannot be read"),
                                     (31, "Only own certificates"), (99, "no longer in NPM"),
                                     (32, "Proxy hosts still use")])
def test_delete_refused_before_npm(site, cid, why):
    c, npm = site
    npm.cert(31, "le", pem(leaf(("le.example.org",), days_left=-5)), chain_pem())["provider"] = "letsencrypt"
    npm.cert(32, "old-in-use", pem(leaf(days_left=-3)), chain_pem())
    npm.host(12, ["old.example.org"], cert=32)
    assert cid not in delete_buttons(c.get("/certificates").text)
    tok = c.app.state.pk.csrf.make(_binding(c), f"/certificates/{cid}/delete")
    r = c.post(f"/certificates/{cid}/delete", data={"csrf_token": tok})
    assert r.status_code == 409 and why in r.text
    assert npm.deleted == [] and not any(x.startswith("DELETE") for x in npm.calls) and actions(c) == []


def _binding(c):
    from proxykeep.web import auth
    s = c.app.state.pk.signer.load(c.cookies.get("pk_session"))
    return auth.session_binding(s)


def test_delete_rule_for_the_main_certificate():
    """The main certificate always has hosts, so "in use" answers first; the rule stays as a
    second line of defence."""
    from datetime import UTC, datetime

    from proxykeep import inventory, upload
    from proxykeep.providers.npm import parse_certificate
    npm = scenario.npm()
    view = inventory._view(parse_certificate(npm.find_cert(25)), 0, datetime.now(UTC))
    assert upload.delete_problem(view, None) is None
    assert upload.delete_problem(view, 25) == "delete.err.main"


def test_npm_refuses_a_certificate_in_use_elsewhere(site):
    c, npm = site
    npm.hidden_use.add(25)                                  # a redirection host we cannot see
    r = delete(c, 25)
    assert r.status_code == 303
    page = c.get(r.headers["location"]).text
    assert "redirection host, 404 host or stream" in page and SECRET_IN_BODY not in page
    a = actions(c)[0]
    assert (a.status, a.message, a.params["status"]) == ("error", "delete.msg.in_use", 400)
    assert npm.find_cert(25) is not None


def test_refused_sign_in_while_deleting_is_not_in_use(site):
    """NPM 2.17.1 refuses a sign-in with 400 as well; only a 400 to the DELETE itself
    means "in use" (here: the account was disabled between the page and the click)."""
    from datetime import UTC, datetime

    from proxykeep import inventory, upload
    from proxykeep.providers.npm import parse_certificate
    c, npm = site
    view = inventory._view(parse_certificate(npm.find_cert(25)), 0, datetime.now(UTC))
    npm.disabled = True
    r = upload.delete(c.app.state.pk.engine, lambda: NpmClient(ENV["NPM_URL"], npm.user, npm.password,
                                                               transport=npm.transport()), view, "admin")
    assert (r.ok, r.message, r.params["error"], r.params["status"]) == (False, "delete.msg.failed", "auth", 400)
    assert actions(c)[0].message == "delete.msg.failed"


def test_delete_form_token_is_per_certificate(site):
    c, npm = site
    page = c.get("/certificates").text
    tok = token(page, "/certificates/25/delete")
    assert c.post("/certificates/30/delete", data={"csrf_token": tok}).status_code == 403
    assert npm.deleted == []


# --- log -----------------------------------------------------------------------------------------

def test_runs_page_and_unfinished_actions(site):
    c, npm = site
    post(c, form(c, name="kept"))
    npm.hidden_use.add(25)
    delete(c, 25)
    engine = c.app.state.pk.engine
    old = utcnow().replace(microsecond=0) - certactions.STALE * 2
    with engine.begin() as conn:
        conn.execute(insert(cert_action).values(kind="upload", npm_cert_id=77, name="half-way", actor="admin",
                                                started_at=old, status="running"))
        conn.execute(insert(cert_action).values(kind="upload", npm_cert_id=None, name="just now", actor="admin",
                                                started_at=utcnow(), status="running"))
    html = c.get("/runs").text
    assert 'id="actions"' in html and "kept" in html and "Uploaded as #100." in html
    assert "NPM refused: the certificate is still in use" in html
    assert "Did not finish: check entry #77 in NPM." in html
    assert html.count("Did not finish") == 1                  # the fresh one may still be running
    overview = c.get("/").text
    assert "An upload or deletion did not finish (half-way): check entry #77 in NPM." in overview
    with engine.connect() as conn:
        assert conn.execute(select(cert_action.c.status).where(cert_action.c.name == "just now")).scalar() == "running"


def test_finished_action_keeps_its_status(engine):
    from proxykeep.db import migrate
    migrate.migrate(engine)
    aid = certactions.start(engine, kind="upload", name="x", actor="admin", params={"hints": []})
    certactions.finish(engine, aid, "ok", message="upload.msg.ok", params={"id": 5})
    certactions.finish(engine, aid, "error", message="late")             # a finished row is never rewritten
    with engine.connect() as conn:
        a = certactions.get(conn, aid)
    assert (a.status, a.message, a.params) == ("ok", "upload.msg.ok", {"hints": [], "id": 5})


# --- review round 1 ---------------------------------------------------------------------------

def test_a_key_in_the_name_field_is_refused_and_not_echoed(site):
    c, npm = site
    r = post(c, form(c, name=KEY))
    assert r.status_code == 400 and "The name holds PEM text" in r.text
    assert KEY_LINE not in r.text and "-----BEGIN PRIVATE KEY" not in r.text
    assert 'id="up-name" name="name" maxlength="100" value=""' in r.text
    fragment = "-----BEGIN PRIVATE KEY----- " + KEY.splitlines()[1]
    r = post(c, form(c, name=fragment))
    assert r.status_code == 400 and KEY.splitlines()[1] not in r.text
    assert npm.calls.count("POST /api/nginx/certificates") == 0 and actions(c) == []


@pytest.mark.parametrize("lost", ["timeout", "protocol"])
def test_an_entry_whose_creation_answer_was_lost_is_removed(site, lost):
    c, npm = site
    npm.cert(90, "same name", None)["meta"] = {}                 # an older empty entry with that name stays
    npm.create_lost = lost
    r = post(c, form(c, name="same name"))
    assert r.status_code == 502 and "Entry #100 was removed again." in r.text
    assert npm.deleted == [100] and npm.find_cert(90) is not None
    a = actions(c)[0]
    assert (a.status, a.message, a.params["cleanup"], a.params["id"]) == ("error", "upload.msg.create_failed",
                                                                        "removed", 100)


def test_a_failed_final_log_write_still_answers(site, monkeypatch):
    c, npm = site
    real = certactions.finish

    def flaky(engine, action_id, status, **kw):
        if status == "ok":
            raise RuntimeError("database gone")
        return real(engine, action_id, status, **kw)
    monkeypatch.setattr(certactions, "finish", flaky)
    r = post(c, form(c))
    assert r.status_code == 303 and npm.find_cert(100)["meta"]
    r = delete(c, 25)
    assert r.status_code == 303 and npm.deleted == [25]
    assert [a.status for a in actions(c)] == ["running", "running"]       # left as is, naming the entries


def test_cleanup_finding_the_entry_gone_counts_as_removed(site):
    c, npm = site
    npm.upload_fail, npm.delete_fail = 400, 404
    r = post(c, form(c))
    assert r.status_code == 502 and actions(c)[0].params["cleanup"] == "removed"


def test_the_preview_shows_only_a_successful_upload(site):
    c, npm = site
    npm.upload_fail, npm.delete_fail = 400, 500                 # the entry stays, the upload failed
    post(c, form(c))
    a = actions(c)[0]
    assert a.status == "error" and npm.find_cert(100) is not None
    page = c.get(f"/switch?from=26&to=100&upload={a.id}").text
    assert 'id="sw-uploaded"' not in page


def test_only_date_parameters_become_dates(site):
    c, npm = site
    npm.find_cert(26)["nice_name"] = "2026-01-01T00:00:00"
    r = post(c, form(c, certificate=npm.find_cert(26)["meta"]["certificate"]))     # the main certificate again
    assert r.status_code == 303
    page = c.get(r.headers["location"]).text
    assert "already in NPM: 2026-01-01T00:00:00 (#26)" in page


def test_files_may_be_left_after_a_lost_upload_answer(site):
    c, npm = site
    npm.upload_lost = True
    r = post(c, form(c))
    assert r.status_code == 502 and "Entry #100 was removed again." in r.text and "/data/custom_ssl/npm-100/" in r.text
    assert actions(c)[0].params["error"] == "timeout"


def test_one_upload_at_a_time(site, monkeypatch):
    from proxykeep import upload
    c, npm = site
    held = []
    real = NpmClient.create_certificate

    def create(self, name):
        held.append(upload.UPLOAD_LOCK.locked())
        return real(self, name)
    monkeypatch.setattr(NpmClient, "create_certificate", create)
    assert post(c, form(c)).status_code == 303
    assert held == [True] and not upload.UPLOAD_LOCK.locked()
