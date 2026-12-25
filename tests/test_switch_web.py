# SPDX-License-Identifier: GPL-3.0-or-later
"""The switch through the web interface, against SQLite and MySQL: preview, start, the
checks on the POST (form token, live state, lock), the run page, undo, the history and
the hints on the overview. Runs are started inline here (spawn), except in one test that
uses the real background thread."""

import logging
import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from proxykeep import runs
from proxykeep.web.app import create_app

import scenario
from certgen import CLIENT, chain_pem, pem, used_leaf
from fakes.npm import SECRET_IN_BODY
from switchhelp import FakeProbe, trust
from webhelp import ORIGIN, make_client, setup_account, token

ENV = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org", "NPM_PASSWORD": "npm-password-123",
       "DNS_PROVIDER": "none", "DOMAINS": "example.org"}


@pytest.fixture
def site(settings_factory):
    npm = scenario.npm()
    probe = FakeProbe(npm)
    c = make_client(settings_factory(**ENV), npm_transport=npm.transport(), trust=trust(), spawn=lambda w: w(),
                    probe=probe, sleep=lambda s: None)
    setup_account(c)
    return c, npm, probe


def checked(html: str) -> dict[int, str]:
    """host id -> "on", "off" or "disabled" from the switch form."""
    out = {}
    for attrs in re.findall(r'<input class="form-check-input" type="checkbox" name="host" ([^>]*)>', html):
        hid = int(re.search(r'value="(\d+)"', attrs).group(1))
        out[hid] = "disabled" if "disabled" in attrs else ("on" if "checked" in attrs else "off")
    return out


def start(c, data=None, frm=26, to=30):
    page = c.get(f"/switch?from={frm}&to={to}").text
    form = {"csrf_token": token(page, "/switch"), "cert_from": str(frm), "cert_to": str(to)}
    if data is None:
        data = {"host": [str(i) for i, v in checked(page).items() if v == "on"]}
    return c.post("/switch", data={**form, **data})


def certs_of(npm):
    return {h["id"]: h["certificate_id"] for h in npm.hosts}


def test_pages_need_sign_in(settings_factory):
    c = make_client(settings_factory(**ENV), trust=trust())
    setup_account(c)
    c.cookies.clear()
    for page in ("/switch", "/runs", "/runs/1"):
        assert c.get(page).headers["location"] == "/login"
    assert c.post("/switch", data={}).headers["location"] == "/login"
    assert c.post("/runs/1/undo", data={}).headers["location"] == "/login"


def test_preview(site):
    c, npm, _ = site
    html = c.get("/switch").text                       # defaults: main certificate → proposal
    assert re.search(r'<option value="26" selected>', html) and re.search(r'<option value="30" selected>', html)
    assert 'id="sw-ok"' in html and "Test DV CA R1" in html
    assert checked(html) == {1: "on", 3: "on", 2: "on", 11: "on", 5: "on", 4: "on", 7: "off", 8: "disabled"}
    assert html.index("app.example.org") < html.index("dev.example.org")       # probe host first
    assert "npm.example.org:443" in html
    assert npm.puts == []


def test_preview_shows_why_a_target_is_refused(site):
    c, _, _ = site
    html = c.get("/switch?from=26&to=25").text
    assert 'id="sw-problems"' in html and "Expired on" in html and "Not valid longer" in html
    assert re.search(r'<button class="btn btn-primary" type="submit" disabled>', html)


def test_run_and_history(site):
    c, npm, probe = site
    before = certs_of(npm)
    r = start(c)
    assert r.status_code == 303 and r.headers["location"] == "/runs/1"
    after = certs_of(npm)
    assert {h for h in after if after[h] != before[h]} == {1, 2, 3, 4, 5, 11}
    assert all(after[h] == 30 for h in (1, 2, 3, 4, 5, 11)) and after[7] == 26 and after[8] == 26
    assert [hid for hid, _ in npm.puts] == [1, 3, 2, 11, 5, 4]                 # order by name, probe first
    assert probe.calls == [("npm.example.org", 443, "app.example.org")]
    page = c.get("/runs/1").text
    assert "done" in page and "6 of 6 switched" in page and 'http-equiv="refresh"' not in page
    assert "Undo" in page and token(page, "/runs/1/undo")
    hist = c.get("/runs").text
    assert 'href="/runs/1"' in hist and "example.org_H2_2026 → example.org_2027b" in hist


def test_post_needs_form_token_and_origin(site):
    c, npm, _ = site
    page = c.get("/switch?from=26&to=30").text
    data = {"csrf_token": token(page, "/switch"), "cert_from": "26", "cert_to": "30", "host": ["1"]}
    assert c.post("/switch", data={**data, "csrf_token": "x"}).status_code == 403
    assert c.post("/switch", data=data, headers={"Origin": "http://evil.example.org"}).status_code == 403
    assert c.post("/switch", data={**data, "host": ["1", "abc"]}).status_code == 400
    # Starlette parses at most 1000 form fields (measured): a larger form never reaches the handler
    assert c.post("/switch", data={**data, "host": [str(i) for i in range(1, 1000)]}).status_code == 400
    assert c.post("/switch", data={**data, "host": [str(i) for i in range(1, 990)]}).status_code == 409
    assert npm.puts == []


def test_certificate_for_clients_only_is_no_target(site):
    """It has the right names, a good chain and lives longest: the preview must not offer
    it and the POST must refuse it, or every host would serve what browsers refuse."""
    c, npm, _ = site
    npm.cert(31, "client-only", pem(used_leaf([CLIENT], None, days_left=300)), chain_pem())
    html = c.get("/switch").text
    assert 'name="cert_to" value="30"' in html           # the proposal is still the server certificate
    html = c.get("/switch?from=26&to=31").text
    assert 'id="sw-problems"' in html and "not one for servers" in html and 'id="sw-ok"' not in html
    r = start(c, {"host": ["1"]}, to=31)
    assert r.status_code == 400 and "does not pass the checks" in r.text
    assert npm.puts == []


def test_live_state_decides(site):
    c, npm, _ = site
    r = start(c, {"host": ["1", "9"]})                 # 9 is not on certificate 26
    assert r.status_code == 409 and "changed since the preview" in r.text
    r = start(c, {"host": ["8"]})                      # not covered
    assert r.status_code == 409
    r = start(c, {"host": []})
    assert r.status_code == 400 and "at least one" in r.text
    r = start(c, {"host": ["1"]}, to=25)               # expired: refused on the POST too
    assert r.status_code == 400 and "does not pass the checks" in r.text
    assert npm.puts == []
    assert runs.acquire(c.app.state.pk.engine) is not None          # every refusal freed the lock


def test_second_switch_waits_for_the_lock(site):
    c, npm, _ = site
    holder = runs.acquire(c.app.state.pk.engine)
    r = start(c, {"host": ["1"]})
    assert r.status_code == 409 and "Another switch is running" in r.text and npm.puts == []
    page = c.get("/switch").text
    assert "A switch is running right now" in page
    assert re.search(r'<button class="btn btn-primary" type="submit" disabled>', page)
    runs.release(c.app.state.pk.engine, holder)


def test_error_run_shows_on_overview_and_nothing_secret(site, caplog):
    c, npm, _ = site
    npm.put_fail[3] = (500, False)                     # dev.example.org: refused, body carries a secret
    caplog.set_level(logging.DEBUG)
    assert start(c).status_code == 303
    page = c.get("/runs/1").text
    assert "stopped with error" in page and "Stopped at dev.example.org" in page
    assert "NPM refused; the host is still on the old certificate. (Unexpected answer (HTTP 500))" in page
    assert certs_of(npm)[1] == 30 and certs_of(npm)[3] == 26
    over = c.get("/").text
    assert 'href="/runs/1"' in over and "stopped with an error" in over
    for text in (page, over, c.get("/runs").text, caplog.text):
        assert SECRET_IN_BODY not in text


def test_undo(site):
    c, npm, probe = site
    start(c)
    npm.find(2)["certificate_id"] = 27                 # moved by hand afterwards
    page = c.get("/runs/1").text
    assert "Goes back (5)" in page and "Left alone (1)" in page and "now on certificate #27" in page
    r = c.post("/runs/1/undo", data={"csrf_token": token(page, "/runs/1/undo")})
    assert r.status_code == 303 and r.headers["location"] == "/runs/2"
    got = certs_of(npm)
    assert [got[h] for h in (1, 3, 11, 5, 4)] == [26] * 5 and got[2] == 27
    assert probe.calls[-1] == ("npm.example.org", 443, "app.example.org")
    two = c.get("/runs/2").text
    assert "Undo" in two and 'href="/runs/1"' in two and "skipped" in two
    one = c.get("/runs/1").text
    assert one.count(">undone<") == 5 and 'href="/runs/2"' in one
    assert "Goes back" not in one and "Left alone (1)" in one          # only the moved host is left
    assert re.search(r'<button class="btn btn-outline-danger" type="submit" disabled>', one)
    assert c.post("/runs/2/undo", data={"csrf_token": "x"}).status_code == 403
    assert c.post("/runs/2/undo", data={"csrf_token": token(one, "/logout")}).status_code == 403


def test_undo_of_an_undo_or_unknown_run(site):
    c, _, _ = site
    start(c)
    page = c.get("/runs/1").text
    c.post("/runs/1/undo", data={"csrf_token": token(page, "/runs/1/undo")})
    s = c.app.state.pk
    from proxykeep.web import auth
    sess = s.signer.load(c.cookies.get("pk_session"))
    tok = s.csrf.make(auth.session_binding(sess), "/runs/2/undo")
    assert c.post("/runs/2/undo", data={"csrf_token": tok}).status_code == 404
    assert c.get("/runs/99").status_code == 404
    assert c.get("/runs/0").status_code == 404


def test_running_and_unfinished(site):
    c, _, _ = site
    engine = c.app.state.pk.engine
    holder = runs.acquire(engine)
    rid = runs.start(engine, kind=runs.SWITCH, cert_from=26, cert_to=30, cert_from_name="a", cert_to_name="b",
                     actor="admin", hosts_planned=3)
    runs.heartbeat(engine, holder, rid)
    runs.host_pending(engine, rid, 1, ("app.example.org",), 26, 30)
    page = c.get(f"/runs/{rid}").text
    assert 'http-equiv="refresh"' in page and "running" in page and 'id="undo"' not in page
    assert "Switch run #1 is running" in c.get("/").text
    runs.release(engine, holder)                          # the process died: the lock is free, the run is not done
    page = c.get(f"/runs/{rid}").text
    assert 'http-equiv="refresh"' not in page and "not finished" in page and "sent, result unknown" in page
    assert "did not finish" in c.get("/").text


def test_background_thread(settings_factory):
    """The default: the run goes on in its own thread after the redirect."""
    npm = scenario.npm()
    c = make_client(settings_factory(**ENV), npm_transport=npm.transport(), trust=trust(), probe=FakeProbe(npm),
                    sleep=lambda s: None)
    setup_account(c)
    assert start(c).status_code == 303
    engine = c.app.state.pk.engine
    for _ in range(100):           # the run ends first, then the lock goes (finally): wait for both
        with engine.connect() as conn:
            if runs.get(conn, 1).status != runs.RUNNING and runs.lock_busy(conn) is None:
                break
        time.sleep(0.05)
    with engine.connect() as conn:
        assert runs.get(conn, 1).status == runs.OK and runs.lock_busy(conn) is None


def test_own_name_goes_last(settings_factory):
    npm = scenario.npm()
    app = create_app(settings_factory(**ENV), npm_transport=npm.transport(), trust=trust(), spawn=lambda w: w(),
                     probe=FakeProbe(npm), sleep=lambda s: None)
    c = TestClient(app, base_url="http://app.example.org:8080", follow_redirects=False)
    c.headers["Origin"] = "http://app.example.org:8080"
    setup_account(c)
    html = c.get("/switch?from=26&to=30").text
    assert html.index("dev.example.org") < html.index("app.example.org")
    assert re.search(r'app\.example\.org</label>.*?ProxyKeep</span>', html, re.S)
    assert start(c).status_code == 303
    assert [h for h, _ in npm.puts][-1] == 1 and npm.puts[0][0] == 3          # dev is the probe host now
    assert ORIGIN != c.headers["Origin"]


def test_newer_certificate_links_to_the_preview(site):
    c, _, _ = site
    assert 'href="/switch?from=26&amp;to=30"' in c.get("/").text
    assert 'href="/switch?from=26&amp;to=30"' in c.get("/certificates").text


def test_connection_page_names_probe_and_trust(site):
    c, _, _ = site
    html = c.get("/connection").text
    assert "npm.example.org:443" in html and "1 from the system, 0 from EXTRA_CA_FILE" in html


def test_unfinished_run_can_be_undone(site):
    """The process died during a run: the lock is free, the run still says `running`.
    Its page offers undo, and undo takes the host whose PUT went out (row `pending`)."""
    c, npm, _ = site
    engine = c.app.state.pk.engine
    holder = runs.acquire(engine)
    rid = runs.start(engine, kind=runs.SWITCH, cert_from=26, cert_to=30, cert_from_name="a", cert_to_name="b",
                     actor="admin", hosts_planned=2)
    runs.host_pending(engine, rid, 1, ("app.example.org",), 26, 30)
    npm.find(1)["certificate_id"] = 30                    # the PUT went through before the process died
    runs.release(engine, holder)
    page = c.get(f"/runs/{rid}").text
    assert "not finished" in page and "Goes back (1)" in page
    r = c.post(f"/runs/{rid}/undo", data={"csrf_token": token(page, f"/runs/{rid}/undo")})
    assert r.status_code == 303 and certs_of(npm)[1] == 26
    with engine.connect() as conn:
        assert runs.get(conn, rid).status == runs.ABORTED


def test_failing_start_frees_lock_and_ends_the_run(settings_factory):
    npm = scenario.npm()

    def no_thread(work):
        raise RuntimeError("cannot start thread")
    c = make_client(settings_factory(**ENV), npm_transport=npm.transport(), trust=trust(), spawn=no_thread,
                    probe=FakeProbe(npm), sleep=lambda s: None)
    c2 = TestClient(c.app, base_url=ORIGIN, follow_redirects=False, raise_server_exceptions=False)
    c2.headers["Origin"] = ORIGIN
    setup_account(c2)
    assert start(c2).status_code == 500
    engine = c.app.state.pk.engine
    with engine.connect() as conn:
        r = runs.get(conn, 1)
        assert (r.status, r.message) == (runs.ERROR, "run.msg.internal") and runs.lock_busy(conn) is None
    assert npm.puts == []


def check_bar(html: str) -> str | None:
    """The "select all / none" bar inside the switch form, or None."""
    form = re.search(r'<form method="post" action="/switch" data-pk-checks>(.*?)</form>', html, re.S)
    if not form:
        return None
    bar = re.search(r'<div [^>]*data-pk-checks-bar[^>]*>.*?</div>', form.group(1), re.S)
    return bar.group(0) if bar else None


def test_select_all_and_none_buttons(site):
    c, npm, _ = site
    bar = check_bar(c.get("/switch?from=26&to=30").text)
    assert bar is not None
    assert " hidden>" in bar.split("\n")[0]                  # shown by proxykeep.js only
    buttons = re.findall(r'<button ([^>]*)>([^<]*)</button>', bar)
    assert [(re.search(r'data-pk-check="(\w+)"', a).group(1), label) for a, label in buttons] == \
        [("all", "Select all"), ("none", "Select none")]
    assert all('type="button"' in a for a, _ in buttons)     # never submits the form
    assert check_bar(c.get("/switch?from=27&to=30").text) is None     # one host: no bar
    assert npm.puts == []


def test_select_buttons_script():
    js = (Path(__file__).parent.parent / "proxykeep/web/static/proxykeep.js").read_text()
    assert "form[data-pk-checks]" in js and "[data-pk-checks-bar]" in js and "[data-pk-check]" in js
    assert "if (!box.disabled) { box.checked = on; }" in js
