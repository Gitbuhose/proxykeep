# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH targets (stage 3b) through the web interface, against SQLite and MySQL: adding with a
scanned host key that must be confirmed or a pasted one, the checks of the form, editing
name, user and the upload default, removing, and the client key from SSH_KEY_FILE."""

from __future__ import annotations

import os
import re

import pytest
from sshhelp import asyncssh

from proxykeep import sshpush, sshtargets

from webhelp import make_client, setup_account, token

HOST_KEY = asyncssh.generate_private_key("ssh-ed25519")
HOST_LINE = " ".join(HOST_KEY.export_public_key().decode().split()[:2])
HOST_FP = HOST_KEY.get_fingerprint("sha256")


class Scanner:
    def __init__(self):
        self.calls = []
        self.answer = sshpush.Scanned(HOST_LINE, HOST_FP)

    def __call__(self, host, port):
        self.calls.append((host, port))
        return self.answer


@pytest.fixture
def site(settings_factory, tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519")
    path = tmp_path / "ssh_key"
    path.write_bytes(key.export_private_key())
    os.chmod(path, 0o600)
    scan = Scanner()
    c = make_client(settings_factory(SSH_KEY_FILE=str(path)), scan=scan)
    setup_account(c)
    c.key = key
    return c, scan


def form(c, **kw):
    page = c.get("/targets")
    assert page.status_code == 200
    data = {"csrf_token": token(page.text, "/targets/new"), "name": "ck", "host": "198.51.100.45", "port": "22",
            "username": "root", "host_key": "", "push_default": "1"}
    data.update(kw)
    return {k: v for k, v in data.items() if v is not None}


def rows(c):
    with c.app.state.pk.engine.connect() as conn:
        return sshtargets.all_rows(conn)


def confirm_fields(html):
    m = re.search(r'<form method="post" action="/targets/new" class="d-flex gap-2">(.*?)</form>', html, re.S)
    assert m
    return dict(re.findall(r'name="([^"]+)" value="([^"]*)"', m.group(1)))


def test_scan_then_confirm_adds_target(site):
    c, scan = site
    r = c.post("/targets/new", data=form(c))
    assert r.status_code == 200
    assert HOST_FP in r.text and rows(c) == []                 # nothing stored before the confirmation
    assert scan.calls == [("198.51.100.45", 22)]
    r = c.post("/targets/new", data=confirm_fields(r.text))
    assert r.status_code == 303 and r.headers["location"] == "/targets?done=added"
    [row] = rows(c)
    assert (row.name, row.host, row.port, row.username, row.host_key, row.push_default) == (
        "ck", "198.51.100.45", 22, "root", HOST_LINE, True)
    assert row.fingerprint == HOST_FP
    page = c.get("/targets?done=added")
    assert "root@198.51.100.45" in page.text and HOST_FP in page.text and "targets-notice" in page.text


def test_confirmed_key_must_match_the_form(site):
    c, _scan = site
    fields = confirm_fields(c.post("/targets/new", data=form(c)).text)
    other = " ".join(asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().split()[:2])
    fields["host_key"] = other
    r = c.post("/targets/new", data=fields)
    assert r.status_code == 409 and rows(c) == []


def test_pasted_key_adds_without_scan(site):
    c, scan = site
    r = c.post("/targets/new", data=form(c, host_key=HOST_LINE + " root@ck", push_default=None))
    assert r.status_code == 303
    assert scan.calls == []
    [row] = rows(c)
    assert row.host_key == HOST_LINE and row.push_default is False


def test_unreachable_target_is_an_error(site):
    c, scan = site
    scan.answer = None
    r = c.post("/targets/new", data=form(c))
    assert r.status_code == 502 and "targets-error" in r.text and rows(c) == []


@pytest.mark.parametrize(("field", "value"), [
    ("name", ""), ("name", "x" * 65), ("host", "not a host"), ("host", "-bad.example.org"), ("host", "1.2.3"),
    ("port", "0"), ("port", "65536"), ("port", "ssh"), ("port", "+22"), ("port", "2_2"), ("port", "\u0662\u0662"),
    ("username", "-root"), ("username", "a b"),
    ("host", "fe80::1%a b"), ("host", "fe80::1%\u00e9"), ("host", "fe80::1%a\ninfo x"), ("host", "198.51.100.45%eth0"),
    ("host", "2001:db8::45%eth0"), ("host", "ck.example.org%eth0"), ("host", "fe80::1%"), ("host", "fe80::1%.."),
    ("host", "b\u00fcro.example.org"),
    ("username", "x" * 33), ("host_key", "ssh-ed25519 broken"),
])
def test_form_checks(site, field, value):
    c, scan = site
    r = c.post("/targets/new", data=form(c, **{field: value}))
    assert r.status_code == 400 and "targets-problems" in r.text
    assert scan.calls == [] and rows(c) == []


@pytest.mark.parametrize(("host", "stored"), [
    ("CK.Example.org.", "ck.example.org"), ("ck", "ck"), ("[2001:db8::45]", "2001:db8::45"),
    ("2001:0db8::0045", "2001:db8::45"), ("198.51.100.45", "198.51.100.45"), ("fe80::1%eth0", "fe80::1%eth0"),
    ("FE80::1%enP2p1s0", "fe80::1%enP2p1s0"), ("CK.example.org", "ck.example.org"),
])
def test_host_forms(site, host, stored):
    c, _scan = site
    assert c.post("/targets/new", data=form(c, host=host, host_key=HOST_LINE)).status_code == 303
    assert rows(c)[0].host == stored


def test_name_must_be_unique(site):
    c, _scan = site
    assert c.post("/targets/new", data=form(c, host_key=HOST_LINE)).status_code == 303
    r = c.post("/targets/new", data=form(c, name=" ck ", host_key=HOST_LINE))
    assert r.status_code == 400 and "ck" in r.text
    assert len(rows(c)) == 1


def test_form_token_and_origin(site):
    c, _scan = site
    data = form(c, host_key=HOST_LINE)
    assert c.post("/targets/new", data={**data, "csrf_token": "x"}).status_code == 403
    assert c.post("/targets/new", data=data, headers={"Origin": "http://evil.example.org"}).status_code == 403
    assert rows(c) == []


def test_signed_out_is_sent_to_login(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    c.cookies.clear()
    assert c.get("/targets").headers["location"] == "/login"
    assert c.post("/targets/new", data={}).headers["location"] == "/login"


def test_edit_name_user_and_default(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    row = rows(c)[0]
    page = c.get(f"/targets/{row.id}")
    assert page.status_code == 200 and HOST_FP in page.text
    r = c.post(f"/targets/{row.id}", data={"csrf_token": token(page.text, f"/targets/{row.id}"),
                                           "name": "ck-lxc", "username": "deploy"})
    assert r.status_code == 303
    [row] = rows(c)
    assert (row.name, row.username, row.push_default, row.host_key) == ("ck-lxc", "deploy", False, HOST_LINE)


def test_edit_refuses_taken_name_and_bad_user(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    c.post("/targets/new", data=form(c, name="other", host_key=HOST_LINE))
    row = [r for r in rows(c) if r.name == "other"][0]
    page = c.get(f"/targets/{row.id}")
    tok = token(page.text, f"/targets/{row.id}")
    assert c.post(f"/targets/{row.id}", data={"csrf_token": tok, "name": "ck", "username": "root"}).status_code == 400
    assert c.post(f"/targets/{row.id}", data={"csrf_token": tok, "name": "other", "username": "-x"}).status_code == 400
    assert sorted(r.name for r in rows(c)) == ["ck", "other"]


def test_edit_token_is_per_target(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    c.post("/targets/new", data=form(c, name="other", host_key=HOST_LINE))
    a, b = rows(c)
    tok_a = token(c.get(f"/targets/{a.id}").text, f"/targets/{a.id}")
    assert c.post(f"/targets/{b.id}", data={"csrf_token": tok_a, "name": "x", "username": "root"}).status_code == 403


def test_remove_needs_the_tick(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    row = rows(c)[0]
    tok = token(c.get(f"/targets/{row.id}").text, f"/targets/{row.id}/delete")
    assert c.post(f"/targets/{row.id}/delete", data={"csrf_token": tok}).status_code == 400
    assert len(rows(c)) == 1
    r = c.post(f"/targets/{row.id}/delete", data={"csrf_token": tok, "sure": "1"})
    assert r.status_code == 303 and rows(c) == []


def test_unknown_target_is_404(site):
    c, _scan = site
    assert c.get("/targets/999").status_code == 404
    assert c.get("/targets/0").status_code == 404


def test_client_key_shown(site):
    c, _scan = site
    page = c.get("/targets").text
    public = " ".join(c.key.export_public_key().decode().split()[:2])
    assert public + " proxykeep" in page
    assert c.key.get_fingerprint("sha256") in page
    assert "PRIVATE" not in page
    conn = c.get("/connection").text
    assert c.key.get_fingerprint("sha256") in conn


@pytest.mark.parametrize(("setup", "code"), [("unset", "missing"), ("absent", "unreadable"), ("rsa", "type")])
def test_client_key_problems_shown(settings_factory, tmp_path, setup, code):
    env = {}
    if setup == "absent":
        env["SSH_KEY_FILE"] = str(tmp_path / "nope")
    elif setup == "rsa":
        path = tmp_path / "rsa"
        path.write_bytes(asyncssh.generate_private_key("ssh-rsa", key_size=2048).export_private_key())
        env["SSH_KEY_FILE"] = str(path)
    c = make_client(settings_factory(**env), scan=Scanner())
    setup_account(c)
    page = c.get("/targets").text
    texts = c.app.state.pk.translator
    assert texts.t("en", f"targets.key.err.{code}", file=env.get("SSH_KEY_FILE", "")) in page.replace("&#39;", "'")


def test_real_scan_against_a_server(settings_factory, rec):
    """The default scanner, against the asyncssh receiver of the suite."""
    c = make_client(settings_factory())
    setup_account(c)
    r = c.post("/targets/new", data=form(c, host="127.0.0.1", port=str(rec.port)))
    assert r.status_code == 200 and rec.host_ed.get_fingerprint("sha256") in r.text
    assert c.post("/targets/new", data=confirm_fields(r.text)).status_code == 303
    assert rows(c)[0].host_key.startswith("ssh-ed25519 ")


def test_cli_check_reports_the_client_key(tmp_path, capsys):
    from proxykeep import cli, config
    key = asyncssh.generate_private_key("ssh-ed25519")
    good = tmp_path / "k"
    good.write_bytes(key.export_private_key())
    base = {"DATA_DIR": str(tmp_path), "DNS_PROVIDER": "none"}
    assert cli.cmd_check(config.load(base), None) == 0
    assert "ssh: not configured" in capsys.readouterr().out
    assert cli.cmd_check(config.load({**base, "SSH_KEY_FILE": str(good)}), None) == 0
    assert key.get_fingerprint("sha256") in capsys.readouterr().out
    assert cli.cmd_check(config.load({**base, "SSH_KEY_FILE": str(tmp_path / "nope")}), None) == 1
    assert "FAIL" in capsys.readouterr().out


def test_removed_target_keeps_its_row_and_frees_the_name(site):
    from proxykeep.db.tables import ssh_target
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    row = rows(c)[0]
    tok = token(c.get(f"/targets/{row.id}").text, f"/targets/{row.id}/delete")
    assert c.post(f"/targets/{row.id}/delete", data={"csrf_token": tok, "sure": "1"}).status_code == 303
    assert c.get(f"/targets/{row.id}").status_code == 404
    assert c.post(f"/targets/{row.id}/delete", data={"csrf_token": tok, "sure": "1"}).status_code == 404
    with c.app.state.pk.engine.connect() as conn:
        kept = conn.execute(ssh_target.select()).all()
    assert len(kept) == 1 and kept[0].removed_at is not None and kept[0].name == "ck"
    assert c.post("/targets/new", data=form(c, host_key=HOST_LINE)).status_code == 303
    assert [r.name for r in rows(c)] == ["ck"] and rows(c)[0].id != row.id


def test_name_unique_without_case(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    assert c.post("/targets/new", data=form(c, name="CK", host_key=HOST_LINE)).status_code == 400


def test_at_most_max_targets(site, monkeypatch):
    c, _scan = site
    monkeypatch.setattr(sshtargets, "MAX_TARGETS", 2)
    for name in ("a", "b"):
        assert c.post("/targets/new", data=form(c, name=name, host_key=HOST_LINE)).status_code == 303
    assert c.post("/targets/new", data=form(c, name="c", host_key=HOST_LINE)).status_code == 400


def test_add_rechecks_the_name_under_the_lock(engine):
    """Two forms for the same name that both passed the check: only one row."""
    from proxykeep.db import migrate
    migrate.migrate(engine)
    checked = sshtargets.Checked(name="ck", host="198.51.100.45", port=22, username="root")
    assert sshtargets.add(engine, checked, HOST_LINE, True) is not None
    assert sshtargets.add(engine, checked, HOST_LINE, True) is None
    with engine.connect() as conn:
        assert len(sshtargets.all_rows(conn)) == 1


def test_edit_rechecks_the_name_under_the_lock(engine):
    from proxykeep.db import migrate
    migrate.migrate(engine)
    a = sshtargets.add(engine, sshtargets.Checked(name="a", host="198.51.100.45", username="root"), HOST_LINE, True)
    sshtargets.add(engine, sshtargets.Checked(name="b", host="198.51.100.45", username="root"), HOST_LINE, True)
    assert sshtargets.edit(engine, a, "B", "root", True, None) is False
    assert sshtargets.edit(engine, a, "a2", "root", True, None) is True
    sshtargets.remove(engine, a)
    assert sshtargets.edit(engine, a, "a3", "root", True, None) is False


def test_loose_key_file_is_warned(settings_factory, tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519")
    path = tmp_path / "k"
    path.write_bytes(key.export_private_key())
    os.chmod(path, 0o644)
    c = make_client(settings_factory(SSH_KEY_FILE=str(path)), scan=Scanner())
    setup_account(c)
    assert 'id="key-loose"' in c.get("/targets").text
    os.chmod(path, 0o600)
    assert 'id="key-loose"' not in c.get("/targets").text


# --- review findings (PR #36) ----------------------------------------------------------------------

@pytest.mark.parametrize(("first", "second"), [("\u00c4rger", "\u00e4rger"), ("\u00c4rger", "\u00c4rger"),
                                               ("Cafe\u0301", "caf\u00e9")])
def test_names_unique_beyond_ascii(site, first, second):
    """SQLite's lower() folds ASCII only; names are compared in Python (NFC, case folded)."""
    c, _scan = site
    assert c.post("/targets/new", data=form(c, name=first, host_key=HOST_LINE)).status_code == 303
    assert c.post("/targets/new", data=form(c, name=second, host_key=HOST_LINE)).status_code == 400
    assert len(rows(c)) == 1


def test_name_cleaned(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, name="  ck\u200b\x07 lxc\u202e ", host_key=HOST_LINE))
    assert rows(c)[0].name == "ck lxc"
    c.post("/targets/new", data=form(c, name="Cafe\u0301", host_key=HOST_LINE))
    assert "Caf\u00e9" in [r.name for r in rows(c)]                     # stored as NFC


def test_add_rechecks_the_limit_under_the_lock(engine, monkeypatch):
    from proxykeep.db import migrate
    migrate.migrate(engine)
    monkeypatch.setattr(sshtargets, "MAX_TARGETS", 1)
    one = sshtargets.Checked(name="a", host="198.51.100.45", username="root")
    two = sshtargets.Checked(name="b", host="198.51.100.45", username="root")
    assert sshtargets.add(engine, one, HOST_LINE, True) is not None
    assert sshtargets.add(engine, two, HOST_LINE, True) is None


def test_confirmation_is_bound_to_address_and_key(site):
    c, _scan = site
    fields = confirm_fields(c.post("/targets/new", data=form(c)).text)
    for change in ({"host": "198.51.100.46"}, {"port": "2222"}):
        r = c.post("/targets/new", data={**fields, **change})
        assert r.status_code == 409 and rows(c) == []
    assert c.post("/targets/new", data=fields).status_code == 303


def test_scanned_weak_key_is_refused_before_confirmation(site):
    c, scan = site
    weak = asyncssh.generate_private_key("ssh-rsa", key_size=1024)
    scan.answer = sshpush.Scanned(" ".join(weak.export_public_key().decode().split()[:2]),
                                  weak.get_fingerprint("sha256"))
    r = c.post("/targets/new", data=form(c))
    assert r.status_code == 502 and "targets-error" in r.text and "confirmed" not in r.text


def test_fifo_as_key_file_does_not_hang(settings_factory, tmp_path):
    import threading
    path = tmp_path / "fifo"
    os.mkfifo(path)
    c = make_client(settings_factory(SSH_KEY_FILE=str(path)), scan=Scanner())
    setup_account(c)
    got = []
    worker = threading.Thread(target=lambda: got.append(c.get("/targets")), daemon=True)
    worker.start()
    worker.join(3)
    if worker.is_alive():                                    # free the hanging open() before failing
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
    assert got and got[0].status_code == 200 and "SSH_KEY_FILE" in got[0].text


def test_edit_and_delete_need_origin_token_and_sign_in(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    row = rows(c)[0]
    page = c.get(f"/targets/{row.id}").text
    edit = {"csrf_token": token(page, f"/targets/{row.id}"), "name": "x", "username": "root"}
    delete = {"csrf_token": token(page, f"/targets/{row.id}/delete"), "sure": "1"}
    evil = {"Origin": "http://evil.example.org"}
    assert c.post(f"/targets/{row.id}", data=edit, headers=evil).status_code == 403
    assert c.post(f"/targets/{row.id}/delete", data=delete, headers=evil).status_code == 403
    assert c.post(f"/targets/{row.id}/delete", data={**delete, "csrf_token": "x"}).status_code == 403
    cookies = dict(c.cookies)
    c.cookies.clear()
    for r in (c.get(f"/targets/{row.id}"), c.post(f"/targets/{row.id}", data=edit),
              c.post(f"/targets/{row.id}/delete", data=delete)):
        assert r.status_code == 303 and r.headers["location"] == "/login"
    c.cookies.update(cookies)
    assert rows(c)[0].name == "ck"


@pytest.mark.parametrize("path", ["/targets/abc", "/targets/1.0", "/targets/%201", "/targets/+1", "/targets/01"])
def test_odd_ids_are_404(site, path):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    assert c.get(path).status_code == 404


def test_markup_in_values_is_escaped(site):
    c, scan = site
    c.post("/targets/new", data=form(c, name='<b id="x">ck</b>', host_key=HOST_LINE))
    page = c.get("/targets").text
    assert '<b id="x">' not in page and "&lt;b id=&#34;x&#34;&gt;ck&lt;/b&gt;" in page
    r = c.post("/targets/new", data=form(c, name='"><script>alert(1)</script>'))
    assert r.status_code == 200 and "<script>alert(1)</script>" not in r.text


def test_failed_edit_keeps_the_box(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    row = rows(c)[0]
    page = c.get(f"/targets/{row.id}").text
    r = c.post(f"/targets/{row.id}", data={"csrf_token": token(page, f"/targets/{row.id}"), "name": "",
                                           "username": "root"})
    assert r.status_code == 400 and 'id="e-default" name="push_default" value="1" checked' not in r.text


# --- review findings (PR #36), second round -------------------------------------------------------

def test_markup_on_the_edit_page_is_escaped(site):
    c, _scan = site
    c.post("/targets/new", data=form(c, name='<b id="x">ck</b>', host_key=HOST_LINE))
    page = c.get(f"/targets/{rows(c)[0].id}").text
    assert '<b id="x">' not in page and "&lt;b id=&#34;x&#34;&gt;ck&lt;/b&gt;" in page


def test_key_file_that_is_no_regular_file(settings_factory, tmp_path):
    """/dev/null opens and reads fine, but is no key file: 'unreadable', not 'invalid'."""
    c = make_client(settings_factory(SSH_KEY_FILE="/dev/null"), scan=Scanner())
    setup_account(c)
    texts = c.app.state.pk.translator
    page = c.get("/targets").text.replace("&#39;", "'")
    assert texts.t("en", "targets.key.err.unreadable", file="/dev/null") in page


def test_limit_race_shows_the_limit(site, monkeypatch):
    """The form passed the check, then the limit was reached before the insert."""
    c, _scan = site
    real = sshtargets.add

    def add_after_another(engine, checked, host_key, push_default):
        monkeypatch.setattr(sshtargets, "MAX_TARGETS", 1)
        real(engine, sshtargets.Checked(name="other", host="198.51.100.46", username="root"), HOST_LINE, True)
        return real(engine, checked, host_key, push_default)

    monkeypatch.setattr(sshtargets, "add", add_after_another)
    r = c.post("/targets/new", data=form(c, host_key=HOST_LINE))
    assert r.status_code == 409 and "At most 1 targets." in r.text and "{max}" not in r.text

