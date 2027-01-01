# SPDX-License-Identifier: GPL-3.0-or-later
"""Agent targets (stage 3d) through the web interface, against SQLite and MySQL: the form and its
line, connecting over the real port, sending after an upload and from the form, what the pages and
the overview say, `proxykeep check`, and that neither code nor key shows up where it should not."""

from __future__ import annotations

import json
import logging
import re
import secrets
import socket
from dataclasses import replace
from datetime import timedelta
from html import unescape

import pytest
from sqlalchemy import update
from sshhelp import answer_for, real_answer
from test_agents import Port, free_port
from test_push_web import ENV, KEY_LINE, _add_target, _client_key, everything_stored, fresh_process  # noqa: F401
from test_push_web import push_form as post_push
from test_push_web import upload as post_upload

from proxykeep import cli, config, sshdeliver
from proxykeep.agents import check, deliver, setup, targets
from proxykeep.certcheck import Problem
from proxykeep.db.tables import agent_target
from proxykeep.privdir import LOCKED, KeyStoreError

import scenario
from certgen import leaf, pem
from switchhelp import FakeProbe, trust
from webhelp import make_client, setup_account, token

FILES = {"kind": "receive", "fullchain": "/etc/nginx/ssl/fullchain.pem", "key": "/etc/nginx/ssl/privkey.pem",
         "reload": "systemctl reload nginx"}


class Site:
    def __init__(self, client, npm):
        self.c, self.npm, self.state = client, npm, client.app.state.pk
        self.engine, self.settings = self.state.engine, self.state.settings

    def ask(self, *args):
        return Port(self.settings.agent_port, self.state.agents.identity().sha256)(*args)

    def post(self, path, page=None, **fields):
        html = self.c.get(page or path).text
        return self.c.post(path, data={"csrf_token": token(html, path), **fields})

    def create(self, name="svc", **fields):
        return self.post("/agents/new", name=name, **{"address": "proxykeep.example.org", "push_default": "1",
                                                     **FILES, **fields})

    def rows(self):
        with self.engine.connect() as conn:
            return targets.all_rows(conn)

    def row(self, name="svc"):
        return next(r for r in self.rows() if r.name == name)

    def log(self):
        with self.engine.connect() as conn:
            return deliver.recent(conn)

    def connect(self, answer, **who) -> str:
        """What the agent does with the line of a page."""
        code, tok = line_of(answer).split(" ")[0].split(".", 1)[1], secrets.token_urlsafe(32)
        status, _ = self.ask("/v1/pair", {"code": code, "token": tok, "hostname": "web01",
                                          "version": setup.agent_version(), **who})
        assert status == 200
        return tok

    def add(self, name="svc", **fields):
        tok = self.connect(self.create(name, **fields))
        return self.row(name).id, tok

    def install(self, tok):
        status, got = self.ask("/v1/fetch", {"version": setup.agent_version()}, tok)
        assert status == 200
        self.report(tok, got, 0, answer_for(got["pem"].encode()).decode())
        return got

    def report(self, tok, got, status, line):
        assert self.ask("/v1/report", {"delivery": got["delivery"], "exit": status, "line": line}, tok)[0] == 204

    def set(self, target_id, **values):
        with self.engine.begin() as conn:
            conn.execute(update(agent_target).where(agent_target.c.id == target_id).values(**values))


def line_of(answer) -> str:
    assert answer.status_code == 200, answer.text
    return unescape(re.search(r'id="set-up-line">([^<]+)</pre>', answer.text).group(1))


@pytest.fixture
def make(settings_factory, tmp_path):
    started = []

    def build(**env):
        npm = scenario.npm()
        c = make_client(settings_factory(**{**ENV, "AGENT_PORT": str(free_port()), "LISTEN_HOST": "127.0.0.1", **env}),
                        npm_transport=npm.transport(), trust=trust(), spawn=lambda w: w(), probe=FakeProbe(npm),
                        sleep=lambda s: None)
        c.__enter__()
        started.append(c)
        setup_account(c)
        return Site(c, npm)
    yield build
    for c in started:
        c.__exit__(None, None, None)


@pytest.fixture
def site(make):
    return make()


# --- the form and the line ---------------------------------------------------------------------------

def test_from_the_form_to_connected(site, caplog):
    caplog.set_level(logging.DEBUG)
    assert not site.state.agents.running                               # no target, no port
    answer = site.create()
    line, row = line_of(answer), site.row()
    code = re.match(rf"PROXYKEEP_CODE={row.id}\.(\S+) sh -c ", line).group(1)
    assert f"https://proxykeep.example.org:{site.settings.agent_port}/agent" in line
    assert site.state.agents.identity().key_pin in line and site.state.agents.running
    assert json.loads(row.setup) == {"receive": {k: v for k, v in FILES.items() if k != "kind"}}
    assert 'id="agent-edit"' not in answer.text                        # first the line, nothing else to do
    assert site.c.get(f"/agents/{row.id}/state").json() == {"state": "waiting"}
    assert code not in site.c.get(f"/agents/{row.id}").text            # shown once
    site.connect(answer)
    assert site.c.get(f"/agents/{row.id}/state").json() == {"state": "connected"}
    page = site.c.get(f"/agents/{row.id}?done=connected").text
    assert 'id="agent-notice"' in page and "web01" in page and "127.0.0.1" in page
    assert code not in caplog.text and code not in everything_stored(site.c)


def test_line_that_was_not_used_in_time(site):
    site.create()
    site.set(site.row().id, code_until=targets.now_utc() - timedelta(seconds=1))
    assert site.c.get(f"/agents/{site.row().id}/state").json() == {"state": "over"}


def test_a_new_line_keeps_the_connection(site):
    target_id, tok = site.add()
    answer = site.post(f"/agents/{target_id}/line", page=f"/agents/{target_id}", address="192.0.2.10:9443")
    assert "https://192.0.2.10:9443/agent" in line_of(answer)
    assert site.ask("/v1/fetch", {}, tok)[0] == 204


@pytest.mark.parametrize(("address", "env", "want"), [
    ("", {"AGENT_ADDRESS": "192.0.2.10"}, "192.0.2.10:{port}"),
    ("", {"AGENT_ADDRESS": "[2001:db8::10]:9443"}, "[2001:db8::10]:9443"),
    ("", {}, "testserver:{port}"),
])
def test_proposed_address(make, address, env, want):
    site = make(**env)
    want = want.format(port=site.settings.agent_port)
    assert f'id="a-address" name="address" value="{want}"' in site.c.get("/agents/new").text


@pytest.mark.parametrize(("fields", "said"), [
    ({"name": ""}, "targets.err.name"),
    ({"address": "https://proxykeep.example.org"}, "agents.err.address"),
    ({"address": "a b"}, "agents.err.address"),
    ({"address": "x$(id)"}, "agents.err.address"),
    ({"address": "proxykeep.example.org:99999"}, "agents.err.address"),
    ({"fullchain": ""}, "agents.err.path_missing"),
    ({"key": "privkey.pem"}, "agents.err.path"),
    ({"kind": "command", "command": " "}, "agents.err.command"),
])
def test_form_says_what_is_wrong_and_keeps_the_rest(site, fields, said):
    r = site.create(**fields)
    assert r.status_code == 400 and 'id="agent-problems"' in r.text and site.rows() == []
    text = site.state.translator.t("en", said, field="", max=1000).split("{")[0]
    assert text.strip(" .") and re.split(r"[:(]", text)[-1].strip(" .")[:20] in unescape(r.text)
    assert "systemctl reload nginx" in r.text and not site.state.agents.running


def test_names_are_taken_once_and_targets_limited(site, monkeypatch):
    site.create()
    assert site.create().status_code == 400 and len(site.rows()) == 1
    monkeypatch.setattr(targets, "MAX_TARGETS", 1)
    assert site.create("other").status_code == 400 and len(site.rows()) == 1


def test_form_values_are_escaped(site):
    r = site.create(name="<b>x</b>", reload='echo "<i>"')
    assert "<b>x" not in r.text
    page = site.c.get(f"/agents/{site.rows()[0].id}").text
    assert "<b>x" not in page and "<i>" not in page


def test_edit_and_delete(site):
    target_id, tok = site.add()
    page = f"/agents/{target_id}"
    r = site.post(page, name="svc2", kind="command", command="/usr/local/bin/take-cert")
    assert r.headers["location"] == f"{page}?done=saved"
    row = site.row("svc2")
    assert json.loads(row.setup) == {"command": "/usr/local/bin/take-cert"} and not row.push_default and row.paired
    assert 'value="/usr/local/bin/take-cert"' in site.c.get(page).text
    assert site.post(page, name="", kind="command", command="x").status_code == 400
    send(site, [target_id])
    assert site.post(f"{page}/delete", page=page).status_code == 400 and site.rows()
    assert site.post(f"{page}/delete", page=page, sure="1").headers["location"] == "/targets?done=removed"
    assert site.rows() == [] and site.log()[0].kind == "removed" and site.state.agents.vault.parcels() == []
    assert site.ask("/v1/fetch", {}, tok)[0] == 403 and site.c.get(page).status_code == 404


@pytest.mark.parametrize("path", ["/agents/new", "/agents/{id}", "/agents/{id}/line", "/agents/{id}/delete",
                                  "/agents/{id}/withdraw"])
def test_forms_need_sign_in_and_token(site, path):
    target_id, _ = site.add()
    path, before = path.format(id=target_id), site.rows()
    assert site.c.post(path, data={"csrf_token": "x", "name": "n", "sure": "1", **FILES}).status_code == 403
    other = token(site.c.get("/targets/push").text, "/targets/push")
    assert site.c.post(path, data={"csrf_token": other, "sure": "1"}).status_code == 403
    site.c.cookies.clear()
    assert site.c.post(path, data={"sure": "1"}).headers["location"] == "/login"
    if not path.endswith(("line", "delete", "withdraw")):
        assert site.c.get(path).headers["location"] == "/login"
    assert site.c.get(f"/agents/{target_id}/state").status_code == 404
    assert site.rows() == before


@pytest.mark.parametrize("target_id", ["999", "0", "x", "1.0"])
def test_unknown_target(site, target_id):
    assert site.c.get(f"/agents/{target_id}").status_code == 404
    assert site.c.get(f"/agents/{target_id}/state").status_code == 404
    for path in ("", "/line", "/delete", "/withdraw"):
        assert site.c.post(f"/agents/{target_id}{path}", data={"sure": "1"}).status_code == 404


def test_port_switched_off_or_taken(make):
    off = make(AGENT_PORT="0")
    page = off.c.get("/agents/new").text
    assert 'id="agent-off"' in page and 'type="submit" disabled' in page
    assert 'id="agent-add"' not in off.c.get("/targets").text
    assert off.create().status_code == 503                             # the target is there, the line is not
    assert 'href="/targets#agents"' in off.c.get("/").text


def test_port_taken(make):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        site = make(AGENT_PORT=str(s.getsockname()[1]))
        r = site.create()
    assert r.status_code == 503 and 'id="agent-error"' in r.text and "set-up-line" not in r.text
    assert 'href="/targets#agents"' in site.c.get("/").text
    assert "could not be opened" in site.c.get("/connection").text


# --- sending -------------------------------------------------------------------------------------------

def send(site, ids, **fields):
    return post_push(site.c, (), **{f"agent_{i}": "1" for i in ids}, **fields)


def upload(site, ids, **fields):
    return post_upload(site.c, **{f"agent_{i}": "1" for i in ids}, **fields)


def test_upload_to_an_agent(site, caplog):
    caplog.set_level(logging.DEBUG)
    target_id, tok = site.add()
    site.create("later")                                               # its line was not pasted yet
    page = site.c.get("/certificates").text
    assert f'name="agent_{target_id}" value="1" checked' in page
    assert f'name="agent_{site.row("later").id}" value="1" disabled' in page
    r = upload(site, [target_id])
    assert r.status_code == 303
    [d] = site.log()
    assert d.open and d.cert_action_id is not None and d.actor == "admin"
    assert 'id="offer-summary"' in site.c.get(r.headers["location"]).text             # on the page of the switch
    assert 'id="offer-summary"' in site.c.get(f"/certificates?action={d.cert_action_id}").text
    got = site.install(tok)
    assert got["pem"].startswith(pem(leaf(days_left=150)).split("\n")[0]) and KEY_LINE in got["pem"]
    [d] = site.log()
    assert (d.color, d.kind) == ("green", "ok") and site.row().last_sha256 == d.sha256
    assert d.line in unescape(site.c.get(f"/agents/{target_id}").text)
    assert KEY_LINE not in everything_stored(site.c) and KEY_LINE not in caplog.text and tok not in caplog.text


def test_send_without_npm(site):
    target_id, tok = site.add(push_default="0")
    before = len(site.npm.certs)
    page = site.c.get("/targets/push").text
    assert f'name="agent_{target_id}" value="1">' in page
    assert f'name="agent_{target_id}" value="1" checked' in site.c.get(f"/targets/push?agent={target_id}").text
    assert send(site, [target_id]).headers["location"] == "/targets?done=offered"
    assert len(site.npm.certs) == before and site.log()[0].cert_action_id is None
    page = site.c.get("/targets?done=offered").text
    assert site.state.translator.t("en", "agents.state.waiting") in page
    site.install(tok)
    assert send(site, []).status_code == 400                           # nothing ticked


@pytest.mark.parametrize("ids", ["unpaired", "gone"])
def test_agents_that_cannot_get_it_stop_the_upload(site, ids):
    target_id, _ = site.add()
    site.create("later")
    bad = site.row("later").id if ids == "unpaired" else 999
    before = len(site.npm.certs)
    r = upload(site, [target_id, bad])
    assert r.status_code == 400 and 'id="upload-problems"' in r.text
    assert ("nothing can go there: later." in r.text) is (ids == "unpaired")
    assert len(site.npm.certs) == before and site.log() == []
    assert KEY_LINE not in r.text


@pytest.mark.parametrize("extra", [{"agent_0": "1"}, {"agent_x": "1"}, {f"agent_{i}": "1" for i in range(1, 110)}])
def test_boxes_stay_strict(site, extra):
    assert post_upload(site.c, **extra).status_code == 400


def test_agents_and_ssh_side_by_side(make, tmp_path, rec):
    site = make(SSH_KEY_FILE=_client_key(tmp_path, rec.client))
    ssh, (agent, tok) = _add_target(site.c, rec), site.add()
    rec.answer = real_answer
    assert upload(site, [agent], **{f"ssh_{ssh}": "1"}).status_code == 303
    with site.engine.connect() as conn:
        [push] = sshdeliver.recent(conn)
    assert push.results[0].color == "green" and push.cert_action_id == site.log()[0].cert_action_id
    site.install(tok)
    assert site.row().last_sha256 == push.sha256


def test_agents_need_no_ssh_key(make, tmp_path):
    """A broken SSH_KEY_FILE stops the SSH targets and not the agents."""
    site = make(SSH_KEY_FILE=str(tmp_path / "missing"))
    target_id, tok = site.add()
    assert upload(site, [target_id]).status_code == 303
    site.install(tok)


def test_parcel_that_cannot_be_written(site, monkeypatch, caplog):
    target_id, _ = site.add()

    def put(*a):
        raise KeyStoreError(LOCKED, "parcel")
    monkeypatch.setattr(site.state.agents.vault, "put", put)
    r = upload(site, [target_id])
    assert r.status_code == 303                                        # NPM has it, the switch goes on
    assert "could not be stored for the agents of 'svc'" in caplog.text and "PRIVATE KEY" not in caplog.text
    assert [d.kind for d in site.log()] == ["unwritable"]
    r = send(site, [target_id])
    assert r.status_code == 500 and KEY_LINE not in r.text
    assert "did not arrive" in found(site)


def test_withdrawn_before_the_target_asks(site):
    target_id, tok = site.add()
    page = f"/agents/{target_id}"
    assert 'id="agent-withdraw"' not in site.c.get(page).text
    send(site, [target_id])
    assert site.post(f"{page}/withdraw", page=page).headers["location"] == f"{page}?done=withdrawn"
    assert site.ask("/v1/fetch", {"now": True}, tok)[0] == 204 and site.state.agents.vault.parcels() == []
    assert site.log()[0].kind == "withdrawn" and 'id="agent-withdraw"' not in site.c.get(page).text
    assert "did not arrive" not in found(site)
    send(site, [target_id])                                            # sent again on purpose, it goes out
    site.install(tok)


def test_withdrawn_while_the_command_ran(site):
    """The certificate is on the target all the same, so its page says so."""
    target_id, tok = site.add()
    send(site, [target_id])
    _, got = site.ask("/v1/fetch", {}, tok)
    site.post(f"/agents/{target_id}/withdraw", page=f"/agents/{target_id}")
    site.report(tok, got, 0, answer_for(got["pem"].encode()).decode())
    assert site.row().last_sha256 == got["sha256"] and site.log()[0].kind == "withdrawn"


def test_another_machine_has_confirmed_nothing(site):
    target_id, tok = site.add()
    send(site, [target_id])
    site.install(tok)
    page = f"/agents/{target_id}"
    site.connect(site.post(f"{page}/line", page=page, address="proxykeep.example.org"))
    row = site.row()
    assert (row.last_sha256, row.last_not_after, row.last_at) == (None, None, None)
    assert site.state.translator.t("en", "targets.last_none") in site.c.get(page).text


# --- what the pages tell ---------------------------------------------------------------------------------

def found(site) -> str:
    return unescape(site.c.get("/").text)


def test_overview_tells_what_needs_a_look(site):
    target_id, tok = site.add()
    link, t = f'href="/agents/{target_id}"', site.state.translator.t
    assert link not in found(site)
    send(site, [target_id])
    assert link not in found(site)                                     # waiting is no trouble
    _, got = site.ask("/v1/fetch", {"version": setup.agent_version()}, tok)
    site.report(tok, got, 1, "error: reload failed")
    assert t("en", "finding.agent_trouble", name="svc") in found(site)
    page = unescape(site.c.get(f"/agents/{target_id}").text)
    assert "error: reload failed" in page and t("en", "agents.state.again") in page
    site.set(target_id, seen_at=targets.now_utc() - timedelta(hours=25))
    assert "has not asked since" in found(site) and t("en", "agents.silent") in site.c.get("/targets").text
    site.set(target_id, seen_at=targets.now_utc(), version="0")
    assert t("en", "finding.agent_old", name="svc") in found(site)
    assert 'id="agent-old"' in site.c.get(f"/agents/{target_id}").text


def test_replaced_delivery_is_no_trouble(site):
    target_id, tok = site.add()
    send(site, [target_id])
    _, got = site.ask("/v1/fetch", {}, tok)
    site.report(tok, got, 1, "error: no")
    send(site, [target_id], certificate=pem(leaf(days_left=151)))
    assert [d.kind for d in site.log()][1] == "replaced"
    assert "did not arrive" not in found(site)
    site.install(tok)
    assert "did not arrive" not in found(site)


@pytest.mark.parametrize("lang", ["en", "de"])
def test_every_kind_has_its_text(site, lang):
    """The pages name every end a delivery can have, in both languages."""
    from proxykeep import sshpush
    en = site.state.translator
    for kind in (deliver.NOT_PAIRED, deliver.UNWRITABLE, deliver.REPLACED, deliver.RECONNECTED, deliver.REMOVED,
                 deliver.EXPIRED, deliver.LOST, deliver.WITHDRAWN, deliver.MISMATCH):
        assert en.t(lang, f"agents.kind.{kind}") != f"agents.kind.{kind}", kind
    for line, status in ((b"ok", 0), (b"refused: x", 1), (b"error: x", 1), (b"busy", 3), (b"", 127), (b"?", 9)):
        kind = sshpush.interpret(status, line).kind
        assert any(en.t(lang, f"{p}.{kind}") != f"{p}.{kind}" for p in ("agents.kind", "push.kind")), kind


# --- settings and check --------------------------------------------------------------------------------------

def test_agent_address_setting():
    assert config.load({}).agent_address is None
    for good in ("192.0.2.10", "proxykeep.example.org:8439", "[2001:db8::1]", "[2001:db8::1]:9443", "docker_host"):
        assert config.load({"AGENT_ADDRESS": good}).agent_address == good
    for bad in ("https://x.example.org", "x.example.org/", "a b", "x:0", "x:99999", "2001:db8::1", "[x]", "x';id"):
        with pytest.raises(config.ConfigError, match="AGENT_ADDRESS"):
            config.load({"AGENT_ADDRESS": bad})


@pytest.mark.parametrize(("values", "problem"), [
    ({"fullchain": "/a", "key": "/a"}, Problem("agents.err.same_path")),
    ({"fullchain": "/a", "key": "/b", "cert": "b"}, Problem("agents.err.path", {"field": "cert"})),
    ({"fullchain": "/a", "key": "/b/"}, Problem("agents.err.path", {"field": "key"})),
    ({"fullchain": "/a", "key": "/b", "reload": "x\ny"}, Problem("agents.err.value", {"field": "reload"})),
    ({"fullchain": "/a", "key": "/b", "reload": "x 'y"}, Problem("agents.err.reload")),
    ({"fullchain": "/a", "key": "/b # c"}, Problem("agents.err.value", {"field": "key"})),
    ({"fullchain": "/a", "key": "/b", "key_mode": "644"}, Problem("agents.err.mode", {"field": "key_mode",
                                                                                      "max": "660"})),
    ({"fullchain": "/a", "key": "/b", "owner": "a b"}, Problem("agents.err.account", {"field": "owner"})),
])
def test_settings_the_receiver_would_refuse(values, problem):
    assert setup.check(setup.Form(values=values)) == (None, [problem])


def test_settings_come_back_as_typed():
    values = {"fullchain": "/a", "key": "/b", "key_mode": "0640", "owner": "www-data", "names": "x.example.org"}
    text, problems = setup.check(setup.Form(values={**values, "group": " "}))
    assert problems == [] and setup.form_of(text) == setup.Form(values=values) and setup.form_of(text).more
    text, _ = setup.check(setup.Form("command", "  /usr/bin/take it "))
    assert setup.form_of(text) == setup.Form("command", "/usr/bin/take it")
    assert setup.form_of(None) == setup.form_of('["x"]') == setup.Form()


def checked(site, **kw):
    return {(state, name): text for state, name, text in check.lines(site.settings, **kw) or []}


def test_check_command(site, capsys):
    assert check.lines(site.settings) is None
    target_id, _ = site.add()
    said = checked(site)
    assert site.state.agents.identity().sha256[:16] in said["ok", "port"] and "svc" in said["ok", "target"]
    assert ("info", "address") in said
    site.set(target_id, seen_at=targets.now_utc() - timedelta(hours=25))
    assert "svc" in checked(site)["warn", "target"]
    site.set(target_id, seen_at=targets.now_utc(), version="0")
    assert "outdated" in checked(site)["ok", "target"]
    site.state.agents.stop()
    assert "does not run in this container" in checked(site)["info", "port"]
    with socket.socket() as web:                                       # the web interface is there, the port not
        web.bind(("127.0.0.1", 0))
        web.listen()
        here = replace(site.settings, listen_port=web.getsockname()[1])
        assert ("fail", "port") in {line[:2] for line in check.lines(here)}
    cli.cmd_check(config.load({"DATA_DIR": site.settings.data_dir, "DNS_PROVIDER": "none", "AGENT_PORT": "0",
                               "DATABASE_URL": site.settings.database_url,
                               **({"DATABASE_PASSWORD": site.settings.database_password}
                                  if site.settings.database_password else {})}), None)
    assert re.search(r"^FAIL +agent +port +AGENT_PORT=0", capsys.readouterr().out, re.M)


def test_check_finds_another_certificate_and_makes_none(site):
    from pathlib import Path
    site.add()
    file = Path(site.state.agents.identity().path)
    file.rename(file.with_suffix(".away"))
    assert "cannot be read" in checked(site)["fail", "port"] and not file.exists()
    site.state.agents.vault.identity()                                 # a new one, the port still shows the old one
    assert "another certificate" in checked(site)["fail", "port"]


def test_check_without_a_database(tmp_path):
    """Before the first start: nothing to say, and no file made."""
    assert check.lines(config.load({"DATA_DIR": str(tmp_path / "data")})) is None
    assert check.lines(config.load({"DATA_DIR": str(tmp_path)})) is None and list(tmp_path.iterdir()) == []
    (tmp_path / "proxykeep.sqlite").touch()
    [(state, name, _)] = check.lines(config.load({"DATA_DIR": str(tmp_path)}))
    assert (state, name) == ("warn", "database")

