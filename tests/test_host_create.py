# SPDX-License-Identifier: GPL-3.0-or-later
"""Creating a proxy host with its DNS rewrites (stage 3), through the web interface,
against SQLite and MySQL: the checks before NPM sees anything, the way through NPM with
every failure (refused, lost answer, nginx test, stored differently, roll-back that fails),
the rewrites per name (added, present, covered by a wildcard, conflict, failed) and the log."""

from __future__ import annotations

import pytest

from proxykeep import changes, dnsedit, hostcreate
from proxykeep.providers.dns import Rewrite

import scenario
from certgen import CLIENT, chain_pem, pem, used_leaf
from fakes.adguard import FakeAdGuard
from webhelp import make_client, setup_account, token

NPM_PASSWORD = "npm-password-123"
ENV = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org", "NPM_PASSWORD": NPM_PASSWORD,
       "ADGUARD_URL": "http://dns.example.org", "ADGUARD_USER": "admin", "ADGUARD_PASSWORD": "adguard-password-1",
       "DOMAINS": "example.org"}


@pytest.fixture
def site(settings_factory):
    npm, ag = scenario.npm(), scenario.adguard()
    c = make_client(settings_factory(**ENV), npm_transport=npm.transport(), dns_transport=ag.transport(),
                    sleep=lambda s: None)
    setup_account(c)
    return c, npm, ag


def fields(c, **kw):
    page = c.get("/hosts/new")
    assert page.status_code == 200
    data = {"csrf_token": token(page.text, "/hosts/new"), "names": "fresh.example.org", "scheme": "http",
            "forward_host": "app_web_1", "forward_port": "8080", "certificate_id": "26", "access_list_id": "0",
            "ssl_forced": "1", "http2": "1", "hsts": "1", "block_exploits": "1", "websocket": "1", "rewrites": "1"}
    data.update(kw)
    return {k: v for k, v in data.items() if v is not None}


def all_changes(c):
    with c.app.state.pk.engine.connect() as conn:
        return list(reversed(changes.recent(conn)))


def test_form_defaults(site):
    c, npm, ag = site
    html = c.get("/hosts/new").text
    assert 'name="names"' in html and 'value="26" selected' in html     # main certificate
    for opt in ("ssl_forced", "http2", "hsts", "block_exploits", "websocket"):
        assert f'id="h-{opt}" name="{opt}" value="1" checked' in html
    assert 'id="h-caching" name="caching" value="1">' in html            # off
    assert 'name="rewrites" value="1" checked' in html
    assert "Internal only" in html                                        # access lists readable
    assert 'value="25"' not in html                                       # expired certificate not offered
    assert c.get("/hosts/new?name=orphan.example.org").text.count("orphan.example.org") >= 1
    assert "/hosts/new" in c.get("/hosts").text


def test_form_without_access_list_right(site):
    c, npm, ag = site
    npm.permissions["access_lists"] = "hidden"
    html = c.get("/hosts/new").text
    assert 'id="h-acl"' in html and 'name="access_list_id"' not in html


def test_create_with_rewrite(site):
    c, npm, ag = site
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 303 and r.headers["location"].startswith("/hosts?change=")
    (body,) = npm.host_creates
    assert body == {"domain_names": ["fresh.example.org"], "forward_scheme": "http", "forward_host": "app_web_1",
                    "forward_port": 8080, "certificate_id": 26, "ssl_forced": True, "http2_support": True,
                    "hsts_enabled": True, "hsts_subdomains": False, "block_exploits": True,
                    "allow_websocket_upgrade": True, "caching_enabled": False, "access_list_id": 0, "enabled": True}
    assert "advanced_config" not in body and "locations" not in body
    assert {"domain": "fresh.example.org", "answer": "npm.example.org", "enabled": True} in ag.rewrites
    host_row, rw_row = all_changes(c)
    assert (host_row.kind, host_row.status, host_row.npm_host_id) == ("host_create", "ok", 50)
    assert host_row.after["forward_host"] == "app_web_1" and host_row.params["rewrites"] == {
        "added": ["fresh.example.org"]}
    assert (rw_row.kind, rw_row.status, rw_row.parent_id) == ("rewrite_add", "ok", host_row.id)
    page = c.get(r.headers["location"]).text
    assert "fresh.example.org" in page and "#50" in page and 'id="change-result"' in page
    runs = c.get("/runs").text
    assert runs.count('id="changes"') == 1 and "fresh.example.org" in runs


def test_without_certificate_tls_options_are_off(site):
    c, npm, ag = site
    assert c.post("/hosts/new", data=fields(c, certificate_id="0")).status_code == 303
    body = npm.host_creates[0]
    assert body["certificate_id"] == 0 and not body["ssl_forced"] and not body["http2_support"]
    assert not body["hsts_enabled"] and body["block_exploits"] and body["allow_websocket_upgrade"]


def test_unticked_boxes_are_off_and_no_rewrite(site):
    c, npm, ag = site
    before = list(ag.rewrites)
    data = fields(c, hsts=None, websocket=None, rewrites=None, access_list_id="3")
    assert c.post("/hosts/new", data=data).status_code == 303
    body = npm.host_creates[0]
    assert not body["hsts_enabled"] and not body["allow_websocket_upgrade"] and body["access_list_id"] == 3
    assert ag.rewrites == before and not ag.writes


@pytest.mark.parametrize(("names", "extra", "error"), [
    ("", {}, "Enter at least one name"),
    ("*.example.org", {}, "wildcards are not supported"),
    ("bad_name.example.org", {}, "not a valid host name"),
    ("a.example.org a.example.org", {}, "listed twice"),
    ("APP.example.org", {}, "already used by proxy host #1"),
    ("npm.example.org", {}, "is the rewrite target itself"),
    ("fresh.example.net", {}, "does not cover fresh.example.net"),
    ("fresh.example.org", {"forward_host": "a/b"}, "not a valid host name or IPv4"),
    ("fresh.example.org", {"forward_host": "2001:db8::1"}, "IPv6 addresses are not supported"),
    ("fresh.example.org", {"forward_port": "70000"}, "from 1 to 65535"),
    ("fresh.example.org", {"forward_port": "8_0"}, "from 1 to 65535"),
    ("fresh.example.org", {"forward_port": "+80"}, "from 1 to 65535"),
    ("fresh.example.org", {"forward_port": "\u0668\u0660"}, "from 1 to 65535"),
    ("fresh.example.org", {"forward_host": "[192.0.2.1]"}, "not a valid host name or IPv4"),
    ("fresh.example.org", {"forward_host": "[2001:db8::1]"}, "IPv6 addresses are not supported"),
    ("fresh.example.org", {"forward_host": "192.0.2.1]"}, "not a valid host name or IPv4"),
    ("fresh.example.org", {"forward_host": "192.0.2.256"}, "not a valid host name or IPv4"),
    ("fresh.example.org", {"forward_host": "1.2.3"}, "not a valid host name or IPv4"),
    ("fresh.example.org", {"forward_host": "0"}, "not a valid host name or IPv4"),
    ("fresh.example.org", {"forward_host": "_"}, "not a valid host name or IPv4"),
    ("192.0.2.1", {}, "not a valid host name"),
    ("1.2", {}, "not a valid host name"),
    ("fresh.example.org", {"scheme": "ftp"}, "Choose http or https"),
    ("fresh.example.org", {"certificate_id": "25"}, "has expired"),
    ("fresh.example.org", {"certificate_id": "999"}, "not in NPM"),
    ("fresh.example.org", {"access_list_id": "77"}, "access list is not available"),
])
def test_checks_before_npm(site, names, extra, error):
    c, npm, ag = site
    r = c.post("/hosts/new", data=fields(c, names=names, **extra))
    assert r.status_code == 400 and error in r.text and 'id="host-problems"' in r.text
    assert not npm.host_creates and not ag.writes and not all_changes(c)


def test_certificate_for_clients_only_is_neither_offered_nor_taken(site):
    c, npm, ag = site
    npm.cert(31, "client-only", pem(used_leaf([CLIENT], None, days_left=300)), chain_pem())
    page = c.get("/hosts/new").text
    assert '<option value="26"' in page and '<option value="31"' not in page
    r = c.post("/hosts/new", data=fields(c, certificate_id="31"))
    assert r.status_code == 400 and "client-only is not one for servers" in r.text
    assert not npm.host_creates and not ag.writes and not all_changes(c)


def test_too_many_names(site):
    c, npm, ag = site
    names = "\n".join(f"h{i}.example.org" for i in range(101))
    r = c.post("/hosts/new", data=fields(c, names=names))
    assert r.status_code == 400 and "At most 100 names" in r.text


def test_name_outside_domains_is_a_hint(site):
    c, npm, ag = site
    r = c.post("/hosts/new", data=fields(c, names="fresh.example.net", certificate_id="0"))
    assert r.status_code == 303 and npm.host_creates
    assert "Not under the configured domains: fresh.example.net" in c.get(r.headers["location"]).text


def test_form_token_and_origin(site):
    c, npm, ag = site
    data = fields(c)
    assert c.post("/hosts/new", data={**data, "csrf_token": "x"}).status_code == 403
    assert c.post("/hosts/new", data=data, headers={"Origin": "http://evil.example.org"}).status_code == 403
    assert not npm.host_creates


def test_refused_by_npm(site):
    """A name used by a host this user cannot see: NPM refuses with 400 (source)."""
    c, npm, ag = site
    npm.hidden_names.add("fresh.example.org")
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "maybe a name is used by a host this user cannot see" in r.text
    assert npm.hosts[-1]["id"] == 11 and not ag.writes
    (row,) = all_changes(c)
    assert (row.status, row.message, row.npm_host_id) == ("error", "host.msg.refused", None)


def test_nginx_failure_is_rolled_back(site):
    c, npm, ag = site
    npm.create_nginx_fail = True
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "nginx test failed" in r.text and "removed again" in r.text
    assert npm.host_deletes == [50] and npm.find(50) is None and not ag.writes
    (row,) = all_changes(c)
    assert (row.status, row.message, row.npm_host_id, row.params["removed"]) == ("error", "host.msg.nginx", 50, 1)


def test_stored_differently_is_rolled_back(site):
    c, npm, ag = site
    npm.create_mangle = {"forward_port": 9999}
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "forward_port" in r.text and npm.host_deletes == [50]


def test_roll_back_that_fails_names_the_host(site):
    c, npm, ag = site
    npm.create_nginx_fail = True
    npm.host_delete_fail = 500
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "delete #50 in NPM by hand" in r.text
    assert all_changes(c)[0].params["removed"] == 0


def test_read_back_fails_and_is_rolled_back(site):
    c, npm, ag = site
    npm.get_fail.add(50)
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "could not be read back" in r.text and npm.host_deletes == [50]


@pytest.mark.parametrize("how", ["timeout", "protocol", "drop", "500"])
def test_lost_answer_finds_the_host_without_a_second_post(site, how):
    """No usable answer although NPM saved the host: a timeout, not JSON, a dropped
    connection (counts as unreachable), or a 500 from the nginx test or the audit log after
    the row was saved (source)."""
    c, npm, ag = site
    npm.host_create_lost = how
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 303 and len(npm.host_creates) == 1
    row = all_changes(c)[0]
    assert (row.npm_host_id, row.params["adopted"]) == (50, 1)
    assert "found the new host #50 afterwards" in c.get(r.headers["location"]).text


def test_found_host_that_differs_is_never_deleted(site):
    """After a lost answer the host found may not be ours: it is reported, not removed."""
    c, npm, ag = site
    npm.host_create_lost = "timeout"
    npm.create_mangle = {"forward_port": 9999}
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "ProxyKeep left it alone" in r.text and "forward_port" in r.text
    assert npm.host_deletes == [] and npm.find(50) is not None and not ag.writes
    row = all_changes(c)[0]
    assert (row.status, row.message, row.npm_host_id) == ("error", "host.msg.adopted_bad", 50)


def test_found_host_still_in_its_nginx_test_is_waited_for(site):
    c, npm, ag = site
    npm.host_create_lost = "timeout"
    npm.pending_reads = 3
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 303 and npm.host_deletes == []


def test_found_host_whose_nginx_test_never_ends_is_left_alone(site):
    c, npm, ag = site
    npm.host_create_lost = "timeout"
    npm.pending_reads = 100
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "ProxyKeep left it alone" in r.text and npm.host_deletes == []
    assert "reported no nginx state" in r.text


def test_refused_and_lost_finds_nothing(site):
    c, npm, ag = site
    npm.host_create_lost = "refused_timeout"
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "no new host with these names was found" in r.text
    assert "No answer in time" in r.text and npm.host_deletes == []


def test_name_taken_after_the_form_was_read(site):
    """A host with one of the names appears after the form was shown: the check on the POST
    reads NPM again and sends nothing. (The same check runs once more under the create lock
    right before the POST: test_two_creates_at_once_run_one_after_the_other.)"""
    c, npm, ag = site
    data = fields(c)
    npm.host(40, ["fresh.example.org"])
    r = c.post("/hosts/new", data=data)
    assert r.status_code in (400, 502) and "proxy host #40" in r.text and not npm.host_creates


def test_read_back_fails_once_then_works(site):
    c, npm, ag = site
    npm.get_fail_once.add(50)
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 303 and npm.host_deletes == []


def test_lost_answer_without_a_host(site):
    c, npm, ag = site
    npm.host_create_fail = None
    npm.host_create_lost = "timeout"
    npm.hosts.append(dict(npm.find(1), id=60, domain_names=["other.example.org"]))
    npm.next_host_id = 70
    # the created host carries other names than asked for: nothing is taken as ours
    npm.create_mangle = {"domain_names": ["mangled.example.org"]}
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "no new host with these names was found" in r.text
    assert len(npm.host_creates) == 1 and all_changes(c)[0].message == "host.msg.lost"


def test_npm_error_on_create(site):
    c, npm, ag = site
    npm.host_create_fail = 500
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 502 and "HTTP 500" in r.text and "FAKE" not in r.text


def test_dns_failure_keeps_the_host(site):
    c, npm, ag = site
    ag.fail_write = 500
    r = c.post("/hosts/new", data=fields(c))
    assert r.status_code == 303 and npm.find(50) is not None
    host_row, rw_row = all_changes(c)
    assert host_row.status == "ok" and host_row.params["rewrites"] == {"failed": ["fresh.example.org"]}
    assert (rw_row.status, rw_row.message) == ("error", "err.http")
    assert "create it from the DNS comparison" in c.get(f"/hosts?change={host_row.id}").text


def test_rewrite_outcomes_per_name(site):
    """present (orphan rewrite to the target), covered (wildcard reaching NPM), conflict
    (own entry with another answer), added."""
    c, npm, ag = site
    ag.rewrites += [{"domain": "*.svc.example.org", "answer": "npm.example.org", "enabled": True},
                    {"domain": "busy.example.org", "answer": "192.0.2.77", "enabled": True}]
    names = "gone.example.org a.svc.example.org busy.example.org fresh.example.org"
    assert c.post("/hosts/new", data=fields(c, names=names, certificate_id="0")).status_code == 303
    host_row = all_changes(c)[0]
    assert host_row.params["rewrites"] == {"present": ["gone.example.org"], "covered": ["a.svc.example.org"],
                                           "conflict": ["busy.example.org"], "added": ["fresh.example.org"]}
    assert [p for p, _ in ag.writes] == ["/control/rewrite/add"]
    page = c.get(f"/hosts?change={host_row.id}").text
    assert "Left alone" in page and "already reaches NPM" in page and "already there" in page


def test_result_box_only_for_a_host_row(site):
    c, npm, ag = site
    assert c.post("/hosts/new", data=fields(c)).status_code == 303
    host_row, rw_row = all_changes(c)
    assert 'id="change-result"' not in c.get(f"/hosts?change={rw_row.id}").text
    assert 'id="change-result"' in c.get(f"/hosts?change={host_row.id}").text


def test_two_creates_at_once_run_one_after_the_other(site):
    """A double click: the second request waits for the first, then finds the name taken –
    one POST only. The fake holds the first POST until a second one arrives (0.5 s at most)."""
    import threading
    c, npm, ag = site
    data = fields(c)
    arrived = threading.Event()
    calls = []

    def hold(body):
        calls.append(body)
        if len(calls) == 1:
            arrived.wait(0.5)
        else:
            arrived.set()
    npm.on_create = hold
    codes = []
    threads = [threading.Thread(target=lambda: codes.append(c.post("/hosts/new", data=data).status_code))
               for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [303, 502] and len(npm.host_creates) == 1
    assert sorted(r.message or "" for r in all_changes(c) if r.kind == "host_create") == ["", "host.msg.taken"]


def test_unfinished_change_shows_on_overview(site):
    c, npm, ag = site
    from datetime import timedelta

    from sqlalchemy import update

    from proxykeep.db.engine import utcnow
    from proxykeep.db.tables import change_action
    engine = c.app.state.pk.engine
    cid = changes.start(engine, kind=changes.HOST_CREATE, subject="half.example.org", actor="admin")
    changes.set_npm_id(engine, cid, 77)
    with engine.begin() as conn:
        conn.execute(update(change_action).values(started_at=utcnow() - timedelta(minutes=16)))
    assert "look at host #77 in NPM" in c.get("/").text
    assert "look at host #77 in NPM" in c.get("/runs").text


# --- units -----------------------------------------------------------------------------

def test_plan_for_name():
    t = "npm.example.org"
    rw = [Rewrite("npm.example.org", "192.0.2.10"), Rewrite("a.example.org", t),
          Rewrite("off.example.org", t, enabled=False), Rewrite("*.w.example.org", t),
          Rewrite("*.x.example.org", "192.0.2.99"), Rewrite("own.example.org", "192.0.2.5")]
    assert dnsedit.plan_for_name("a.example.org", rw, t) == dnsedit.PRESENT
    assert dnsedit.plan_for_name("off.example.org", rw, t) == dnsedit.CONFLICT
    assert dnsedit.plan_for_name("own.example.org", rw, t) == dnsedit.CONFLICT
    assert dnsedit.plan_for_name("b.w.example.org", rw, t) == dnsedit.COVERED
    assert dnsedit.plan_for_name("b.x.example.org", rw, t) == dnsedit.ADDED      # wildcard elsewhere: exact wins
    assert dnsedit.plan_for_name("new.example.org", rw, t) == dnsedit.ADDED


def test_add_for_host_confirms_by_reading_back(engine):
    from proxykeep.db import migrate
    migrate.migrate(engine)
    ag = FakeAdGuard(rewrites=[])

    def open_dns():
        from proxykeep.providers.dns.adguard import AdGuard
        return AdGuard("http://dns.example.org", ag.user, ag.password, transport=ag.transport())

    real = ag._write

    def twice(request):                 # a server that stores the entry twice: not confirmed
        resp = real(request)
        if request.url.path == "/control/rewrite/add":
            ag.rewrites.append(dict(ag.rewrites[-1]))
        return resp
    ag._write = twice
    out = dnsedit.add_for_host(engine, open_dns, "x.example.org", "npm.example.org", "admin", parent_id=None)
    assert out.result == dnsedit.FAILED
    with engine.connect() as conn:
        row = changes.get(conn, out.change_id)
    assert (row.status, row.message, row.params["found"]) == ("error", "change.msg.not_confirmed", 2)


def test_two_rewrite_adds_at_once_give_one_entry(engine):
    """Without the writer lock both would read an empty list and add the entry twice
    (AdGuard does not refuse duplicates, measured)."""
    import threading

    from proxykeep.db import migrate
    from proxykeep.providers.dns.adguard import AdGuard
    migrate.migrate(engine)
    ag = FakeAdGuard(rewrites=[])
    lists = []
    second = threading.Event()

    def hold():
        lists.append(1)
        if len(lists) == 1:
            second.wait(0.5)
        else:
            second.set()
    ag.on_list = hold

    def open_dns():
        return AdGuard("http://dns.example.org", ag.user, ag.password, transport=ag.transport())
    threads = [threading.Thread(target=dnsedit.add_for_host, args=(engine, open_dns, "x.example.org",
                                                                   "npm.example.org", "admin"),
                                kwargs={"parent_id": None}) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [r["domain"] for r in ag.rewrites] == ["x.example.org"]


def test_find_lost_skips_known_hosts():
    from proxykeep.providers.npm import NpmClient

    import scenario as sc
    npm = sc.npm()
    npm.host(60, ["fresh.example.org"])
    with NpmClient("http://npm.example.org:81", npm.user, npm.password, transport=npm.transport()) as c:
        assert hostcreate._find_lost(c, ("fresh.example.org",), {60}) is None
        assert hostcreate._find_lost(c, ("fresh.example.org",), set()) == 60


def test_name_and_forward_patterns():
    assert hostcreate.NAME_RE.fullmatch("app.example.org")
    assert not hostcreate.NAME_RE.fullmatch("app")
    assert not hostcreate.NAME_RE.fullmatch("-x.example.org")
    assert not hostcreate.NAME_RE.fullmatch("x" * 64 + ".example.org")
    assert hostcreate.FORWARD_RE.fullmatch("app_web_1")
    assert not hostcreate.FORWARD_RE.fullmatch("a b")
    assert hostcreate.split_names(" A.example.org,b.example.org.\n c.example.org ") == [
        "a.example.org", "b.example.org", "c.example.org"]
