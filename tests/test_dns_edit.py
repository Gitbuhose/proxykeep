# SPDX-License-Identifier: GPL-3.0-or-later
"""Buttons in the DNS comparison and undo from the change log (stage 3), through the web
interface, against SQLite and MySQL: which buttons a finding gets, the confirmation page,
the POST that plans again on the live list, the read-back, and undo of rewrite changes and
of a created host."""

from __future__ import annotations

import re

import pytest

from proxykeep import changes, dnsedit
from proxykeep.providers.dns import Rewrite

import scenario
from webhelp import make_client, setup_account, token

ENV = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org", "NPM_PASSWORD": "npm-password-123",
       "ADGUARD_URL": "http://dns.example.org", "ADGUARD_USER": "admin", "ADGUARD_PASSWORD": "adguard-password-1",
       "DOMAINS": "example.org"}


@pytest.fixture
def site(settings_factory):
    npm, ag = scenario.npm(), scenario.adguard()
    c = make_client(settings_factory(**ENV), npm_transport=npm.transport(), dns_transport=ag.transport(),
                    sleep=lambda s: None)
    setup_account(c)
    return c, npm, ag


def confirm(c, **params):
    page = c.get("/dns/rewrite", params=params)
    return page


def submit(c, page, action="/dns/rewrite"):
    fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page.text))
    extra = re.findall(r'name="rewrite" value="(\d+)" checked', page.text)
    data = {**fields, "csrf_token": token(page.text, action)}
    if extra:
        data["rewrite"] = extra
    return c.post(action, data=data)


def rewrites(ag):
    return sorted((r["domain"], r["answer"], r.get("enabled", True)) for r in ag.rewrites)


def log(c):
    with c.app.state.pk.engine.connect() as conn:
        return list(reversed(changes.recent(conn)))


def test_buttons_follow_the_findings(site):
    c, npm, ag = site
    html = c.get("/dns").text

    def row(text):
        return next(r for r in re.findall(r"<tr data-pk-tags=.*?</tr>", html, re.S) if f">{text}<" in r)
    assert "op=add&amp;domain=lost.example.org" in row("lost.example.org")
    assert "op=add&amp;domain=public.example.org" in row("public.example.org")
    assert "op=point&amp;domain=direct.example.org" in row("direct.example.org")
    assert "op=enable&amp;domain=off.example.org&amp;answer=npm.example.org" in row("off.example.org")
    assert "op=delete&amp;domain=gone.example.org" in row("gone.example.org")
    assert "/hosts/new?name=gone.example.org" in row("gone.example.org")
    for quiet in ("app.example.org", "dev.example.org", "ext.example.org", "broken.example.org", "db.example.org"):
        assert "/dns/rewrite" not in row(quiet), quiet


def test_no_buttons_without_dns(settings_factory):
    npm = scenario.npm()
    c = make_client(settings_factory(**{**ENV, "DNS_PROVIDER": "none"}), npm_transport=npm.transport())
    setup_account(c)
    assert "/dns/rewrite" not in c.get("/dns").text
    assert c.get("/dns/rewrite", params={"op": "add", "domain": "lost.example.org"}).status_code == 400


def test_add_rewrite(site):
    c, npm, ag = site
    page = confirm(c, op="add", domain="lost.example.org")
    assert page.status_code == 200 and "lost.example.org → npm.example.org" in page.text
    assert not ag.writes
    r = submit(c, page)
    assert r.status_code == 303 and r.headers["location"].startswith("/dns?change=")
    assert ("lost.example.org", "npm.example.org", True) in rewrites(ag)
    (row,) = log(c)
    assert (row.kind, row.status, row.before, row.after["answer"]) == ("rewrite_add", "ok", None, "npm.example.org")
    assert "Rewrite created: lost.example.org → npm.example.org" in c.get(r.headers["location"]).text


def test_point_ip_entry_at_the_target(site):
    c, npm, ag = site
    page = confirm(c, op="point", domain="direct.example.org")
    assert "direct.example.org → 192.0.2.10" in page.text and "direct.example.org → npm.example.org" in page.text
    assert submit(c, page).status_code == 303
    assert ("direct.example.org", "npm.example.org", True) in rewrites(ag)
    assert ("direct.example.org", "192.0.2.10", True) not in rewrites(ag)
    assert log(c)[0].kind == "rewrite_update"


def test_enable(site):
    c, npm, ag = site
    page = confirm(c, op="enable", domain="off.example.org", answer="npm.example.org")
    assert submit(c, page).status_code == 303
    assert ("off.example.org", "npm.example.org", True) in rewrites(ag)


def test_delete_orphan_warns_about_equal_entries(site):
    c, npm, ag = site
    ag.rewrites.append({"domain": "gone.example.org", "answer": "npm.example.org", "enabled": True})
    page = confirm(c, op="delete", domain="gone.example.org", answer="npm.example.org")
    assert 'id="confirm-equal"' in page.text and "2 entries" in page.text
    r = submit(c, page)
    assert r.status_code == 303 and all(d != "gone.example.org" for d, _, _ in rewrites(ag))
    assert "(2 equal entries)" in c.get(r.headers["location"]).text


@pytest.mark.parametrize(("params", "why"), [
    ({"op": "delete", "domain": "app.example.org", "answer": "npm.example.org"}, "changed"),   # not an orphan
    ({"op": "delete", "domain": "db.example.org", "answer": "192.0.2.40"}, "changed"),        # own, on purpose
    ({"op": "add", "domain": "app.example.org"}, "changed"),                                  # already ok
    ({"op": "add", "domain": "nohost.example.org"}, "changed"),                               # no proxy host
    ({"op": "point", "domain": "dev.example.org"}, "changed"),                                # bypass
    ({"op": "enable", "domain": "app.example.org", "answer": "npm.example.org"}, "changed"),
    ({"op": "rename", "domain": "app.example.org"}, "Unknown change"),
])
def test_only_the_offered_repairs_go_through(site, params, why):
    """Whatever a form sends, the POST plans on the live list by the comparison's findings."""
    c, npm, ag = site
    assert c.get("/dns/rewrite", params=params).status_code == 409
    page = c.get("/dns/rewrite", params={"op": "add", "domain": "lost.example.org"})
    data = {"csrf_token": token(page.text, "/dns/rewrite"), "expect": "", "answer": "", **params}
    r = c.post("/dns/rewrite", data=data)
    assert r.status_code == 409 and why in r.text and not ag.writes and not log(c)


def test_enable_only_where_the_finding_is_disabled(site):
    """A switched-off second entry next to a working one: switching it on would add a second
    answer; the finding is `ok`, so no button and no change."""
    c, npm, ag = site
    ag.rewrites.append({"domain": "app.example.org", "answer": "192.0.2.99", "enabled": False})
    assert "op=enable&amp;domain=app.example.org" not in c.get("/dns").text
    assert c.get("/dns/rewrite", params={"op": "enable", "domain": "app.example.org",
                                         "answer": "192.0.2.99"}).status_code == 409


def test_post_refuses_when_the_entry_changed_since_the_page(site):
    c, npm, ag = site
    page = confirm(c, op="point", domain="direct.example.org")
    for rw in ag.rewrites:
        if rw["domain"] == "direct.example.org":
            rw["answer"] = "192.0.2.11"                     # NPM's other address? someone edited it
    ag.rewrites.append({"domain": "npm.example.org", "answer": "192.0.2.11", "enabled": True})
    r = submit(c, page)
    assert r.status_code == 409 and "changed meanwhile" in r.text and not ag.writes


def test_form_token_and_origin(site):
    c, npm, ag = site
    page = confirm(c, op="add", domain="lost.example.org")
    fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page.text))
    assert c.post("/dns/rewrite", data={**fields, "csrf_token": "x"}).status_code == 403
    assert c.post("/dns/rewrite", data={**fields, "csrf_token": token(page.text, "/dns/rewrite")},
                  headers={"Origin": "http://evil.example.org"}).status_code == 403
    assert not ag.writes


def test_not_confirmed_when_the_list_does_not_show_it(site):
    c, npm, ag = site
    real = ag._write

    def lose(request):                  # a second DNS instance that drops the write
        resp = real(request)
        ag.rewrites.pop()
        return resp
    ag._write = lose
    r = submit(c, confirm(c, op="add", domain="lost.example.org"))
    assert r.status_code == 303
    (row,) = log(c)
    assert (row.status, row.message) == ("error", "change.msg.not_confirmed")


def test_dns_error_is_logged(site):
    c, npm, ag = site
    page = confirm(c, op="add", domain="lost.example.org")
    ag.fail_write = 500
    r = submit(c, page)
    assert r.status_code == 303 and log(c)[0].message == "err.http"
    assert "HTTP 500" in c.get(r.headers["location"]).text


def test_no_wildcard_rewrite_from_a_button(site):
    """A proxy host named *.wild.example.org has no rewrite: no button, and a hand-made
    request is refused – ProxyKeep never writes a wildcard entry."""
    c, npm, ag = site
    npm.host(40, ["*.wild.example.org"])
    assert "domain=%2A.wild.example.org" not in c.get("/dns").text
    page = c.get("/dns/rewrite", params={"op": "add", "domain": "*.wild.example.org"})
    assert page.status_code == 409 and "wildcard" in page.text
    good = confirm(c, op="add", domain="lost.example.org")
    r = c.post("/dns/rewrite", data={"csrf_token": token(good.text, "/dns/rewrite"), "op": "add",
                                     "domain": "*.wild.example.org", "answer": "", "expect": ""})
    assert r.status_code == 409 and not ag.writes


def test_point_never_changes_a_wildcard_entry(site):
    """A host whose name reaches NPM's address through a wildcard entry: pointing it would
    change every name below the wildcard."""
    c, npm, ag = site
    npm.host(41, ["x.lab2.example.org"])
    ag.rewrites.append({"domain": "*.lab2.example.org", "answer": "192.0.2.10", "enabled": True})
    html = c.get("/dns").text
    assert "op=point&amp;domain=x.lab2.example.org" not in html
    assert c.get("/dns/rewrite", params={"op": "point", "domain": "x.lab2.example.org"}).status_code == 409


def test_point_replaces_the_npm_address_of_several(site):
    c, npm, ag = site
    ag.rewrites.insert(0, {"domain": "direct.example.org", "answer": "192.0.2.77", "enabled": True})
    page = confirm(c, op="point", domain="direct.example.org")
    assert "direct.example.org → 192.0.2.10" in page.text
    assert submit(c, page).status_code == 303
    assert ("direct.example.org", "192.0.2.77", True) in rewrites(ag)
    assert ("direct.example.org", "192.0.2.10", True) not in rewrites(ag)


def test_enable_keeps_the_spelling(site):
    c, npm, ag = site
    for rw in ag.rewrites:
        if rw["domain"] == "off.example.org":
            rw["answer"] = "NPM.Example.org"
    page = confirm(c, op="enable", domain="off.example.org", answer="npm.example.org")
    assert submit(c, page).status_code == 303
    assert {"domain": "off.example.org", "answer": "NPM.Example.org", "enabled": True} in ag.rewrites
    (row,) = log(c)
    undo(c, row.id)
    assert {"domain": "off.example.org", "answer": "NPM.Example.org", "enabled": False} in ag.rewrites


def test_delete_counts_equal_entries_like_adguard(site):
    """Entries that differ in the answer's case are not equal for AdGuard: one goes, the
    count says 1 and the read-back confirms it."""
    c, npm, ag = site
    ag.rewrites.append({"domain": "gone.example.org", "answer": "NPM.example.org", "enabled": True})
    page = confirm(c, op="delete", domain="gone.example.org", answer="npm.example.org")
    assert 'id="confirm-equal"' not in page.text
    assert submit(c, page).status_code == 303
    assert log(c)[0].status == "ok"
    assert [r["answer"] for r in ag.rewrites if r["domain"] == "gone.example.org"] == ["NPM.example.org"]


# --- undo --------------------------------------------------------------------------------

def undo(c, change_id):
    page = c.get(f"/changes/{change_id}/undo")
    return page, (submit(c, page, f"/changes/{change_id}/undo") if 'type="submit"' in page.text
                  and f'action="/changes/{change_id}/undo"' in page.text else None)


def test_undo_add_update_delete(site):
    c, npm, ag = site
    start = rewrites(ag)
    submit(c, confirm(c, op="add", domain="lost.example.org"))
    submit(c, confirm(c, op="point", domain="direct.example.org"))
    submit(c, confirm(c, op="delete", domain="gone.example.org", answer="npm.example.org"))
    add_row, point_row, delete_row = log(c)
    for row in (delete_row, point_row, add_row):
        page, r = undo(c, row.id)
        assert r is not None and r.status_code == 303, page.text[:500]
    assert rewrites(ag) == start
    runs = c.get("/runs").text
    assert runs.count("undone by #") == 3 and runs.count("undoes #") == 3
    page, r = undo(c, add_row.id)                       # once only
    assert r is None and "cannot be undone" in page.text


def test_undo_puts_a_deleted_entry_back_in_its_spelling(site):
    c, npm, ag = site
    ag.rewrites.append({"domain": "shout.example.org", "answer": "NPM.example.org", "enabled": True})
    submit(c, confirm(c, op="delete", domain="shout.example.org", answer="npm.example.org"))
    (row,) = log(c)
    assert row.before["answer"] == "NPM.example.org"
    undo(c, row.id)
    assert {"domain": "shout.example.org", "answer": "NPM.example.org", "enabled": True} in ag.rewrites


def test_undo_needs_the_fingerprint(site):
    c, npm, ag = site
    submit(c, confirm(c, op="add", domain="lost.example.org"))
    (row,) = log(c)
    page = c.get(f"/changes/{row.id}/undo")
    r = c.post(f"/changes/{row.id}/undo", data={"csrf_token": token(page.text, f"/changes/{row.id}/undo")})
    assert r.status_code == 409 and ("lost.example.org", "npm.example.org", True) in rewrites(ag)


def test_undo_refused_when_the_list_changed_since_the_page(site):
    """An equal entry appeared after the page: the delete would take both – refused."""
    c, npm, ag = site
    submit(c, confirm(c, op="add", domain="lost.example.org"))
    (row,) = log(c)
    page = c.get(f"/changes/{row.id}/undo")
    ag.rewrites.append({"domain": "lost.example.org", "answer": "npm.example.org", "enabled": True})
    r = submit(c, page, f"/changes/{row.id}/undo")
    assert r.status_code == 409 and "changed meanwhile" in r.text
    assert [r["domain"] for r in ag.rewrites].count("lost.example.org") == 2


def test_undo_refused_when_the_entry_changed(site):
    c, npm, ag = site
    submit(c, confirm(c, op="add", domain="lost.example.org"))
    (row,) = log(c)
    ag.rewrites = [r for r in ag.rewrites if r["domain"] != "lost.example.org"]
    page, r = undo(c, row.id)
    assert r is None and page.status_code == 409 and "no longer there" in page.text


def create_host(c):
    page = c.get("/hosts/new")
    data = {"csrf_token": token(page.text, "/hosts/new"), "names": "fresh.example.org\nfresh2.example.org",
            "scheme": "http", "forward_host": "app_web_1", "forward_port": "8080", "certificate_id": "26",
            "access_list_id": "0", "ssl_forced": "1", "rewrites": "1"}
    assert c.post("/hosts/new", data=data).status_code == 303


def test_undo_host_create_with_its_rewrites(site):
    c, npm, ag = site
    create_host(c)
    host_row = log(c)[0]
    page = c.get(f"/changes/{host_row.id}/undo")
    assert 'id="confirm-host"' in page.text and page.text.count('name="rewrite"') == 2
    r = submit(c, page, f"/changes/{host_row.id}/undo")
    assert r.status_code == 303 and npm.host_deletes == [host_row.npm_host_id]
    assert all(not d.startswith("fresh") for d, _, _ in rewrites(ag))
    kinds = [x.kind for x in log(c)]
    assert kinds.count("host_delete") == 1 and kinds.count("rewrite_delete") == 2
    assert "Proxy host fresh.example.org (#50) deleted." in c.get(r.headers["location"]).text


def test_undo_host_reports_a_rewrite_left_in_place(site):
    c, npm, ag = site
    create_host(c)
    host_row = log(c)[0]
    page = c.get(f"/changes/{host_row.id}/undo")
    ag.rewrites.append({"domain": "fresh.example.org", "answer": "npm.example.org", "enabled": True})
    r = submit(c, page, f"/changes/{host_row.id}/undo")
    assert r.status_code == 303 and npm.host_deletes == [50]
    result = c.get(r.headers["location"]).text
    assert "Rewrites deleted: fresh2.example.org" in result
    assert "Rewrites left in place" in result and "fresh.example.org –" in result


def test_undo_host_with_a_lost_delete_answer(site):
    c, npm, ag = site
    create_host(c)
    host_row = log(c)[0]
    npm.host_delete_lost = True
    r = submit(c, c.get(f"/changes/{host_row.id}/undo"), f"/changes/{host_row.id}/undo")
    assert r.status_code == 303 and npm.find(50) is None
    assert [x.status for x in log(c) if x.kind == "host_delete"] == ["ok"]


def test_undo_host_keeps_unticked_rewrites(site):
    c, npm, ag = site
    create_host(c)
    host_row = log(c)[0]
    page = c.get(f"/changes/{host_row.id}/undo")
    fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page.text))
    action = f"/changes/{host_row.id}/undo"
    r = c.post(action, data={**fields, "csrf_token": token(page.text, action)})
    assert r.status_code == 303 and npm.host_deletes == [50]
    assert ("fresh.example.org", "npm.example.org", True) in rewrites(ag)


def test_undo_host_refused_after_a_change(site):
    c, npm, ag = site
    create_host(c)
    host_row = log(c)[0]
    npm.find(50)["forward_port"] = 9090
    page = c.get(f"/changes/{host_row.id}/undo")
    assert 'id="confirm-host-problem"' in page.text and "was changed since" in page.text
    assert f'action="/changes/{host_row.id}/undo"' not in page.text
    # a hand-made POST is refused as well
    r = c.post(f"/changes/{host_row.id}/undo",
               data={"csrf_token": c.app.state.pk.csrf.make(_binding(c), f"/changes/{host_row.id}/undo")})
    assert r.status_code == 409 and npm.host_deletes == []


def _binding(c):
    from proxykeep.web import auth
    s = c.app.state.pk.signer.load(c.cookies.get("pk_session"))
    return auth.session_binding(s)


def test_undo_of_an_adopted_host_is_refused(site):
    c, npm, ag = site
    npm.host_create_lost = "timeout"
    create_host(c)
    host_row = log(c)[0]
    assert host_row.params.get("adopted") == 1
    assert f"/changes/{host_row.id}/undo" not in c.get("/runs").text
    r = c.post(f"/changes/{host_row.id}/undo",
               data={"csrf_token": c.app.state.pk.csrf.make(_binding(c), f"/changes/{host_row.id}/undo")})
    assert r.status_code == 409 and npm.host_deletes == []


def test_unknown_change(site):
    c, npm, ag = site
    assert c.get("/changes/999/undo").status_code == 404


# --- units -------------------------------------------------------------------------------

def test_confirmed_counts_exactly():
    t = "npm.example.org"
    off = Rewrite("a.example.org", t, False)
    on = Rewrite("a.example.org", t, True)
    p = dnsedit.Plan(dnsedit.ENABLE, "a.example.org", off, on, 1)
    assert dnsedit._confirmed([off], [on], p)
    assert not dnsedit._confirmed([off], [off], p)                 # nothing happened
    assert not dnsedit._confirmed([off], [on, on], p)              # added twice
    assert not dnsedit._confirmed([off], [off, on], p)             # added instead of replaced
    dup = [Rewrite("b.example.org", t), Rewrite("b.example.org", t)]
    pd = dnsedit.Plan(dnsedit.DELETE, "b.example.org", dup[0], None, 2)
    assert dnsedit._confirmed(dup, [], pd) and not dnsedit._confirmed(dup, dup[:1], pd)


def test_fingerprint_changes_with_the_plan():
    a = dnsedit.Plan(dnsedit.ADD, "a.example.org", None, Rewrite("a.example.org", "npm.example.org"), 0)
    b = dnsedit.Plan(dnsedit.ADD, "a.example.org", None, Rewrite("a.example.org", "npm2.example.org"), 0)
    assert dnsedit.fingerprint(a) != dnsedit.fingerprint(b) and len(dnsedit.fingerprint(a)) == 32
