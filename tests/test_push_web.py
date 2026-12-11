# SPDX-License-Identifier: GPL-3.0-or-later
"""Pushing chain and key to SSH targets (stage 3b) through the web interface, against SQLite
and MySQL, with a real asyncssh receiver: after an upload (ticks in the upload form) and
from the form "push to SSH targets", the checks before anything leaves ProxyKeep, the log,
recovery after a stop, the hint on targets older than NPM's main certificate – and that the
private key shows up nowhere."""

from __future__ import annotations

import logging
import os
from datetime import timedelta

import pytest
from sqlalchemy import text
from sshhelp import answer_for, asyncssh, real_answer

from proxykeep import sshdeliver, sshtargets
from proxykeep.db.tables import ssh_push_target
from proxykeep.secret import Secret

import scenario
from certgen import chain_pem, key_pem, leaf, pem
from conftest import ALL_TABLES
from switchhelp import FakeProbe, trust
from webhelp import make_client, setup_account, token

ENV = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org", "NPM_PASSWORD": "npm-password-123",
       "DNS_PROVIDER": "none", "DOMAINS": "example.org"}
KEY = key_pem("rsa")
KEY_LINE = KEY.splitlines()[5]


def _client_key(tmp_path, key=None) -> str:
    key = key or asyncssh.generate_private_key("ssh-ed25519")
    path = tmp_path / "ssh_key"
    path.write_bytes(key.export_private_key())
    os.chmod(path, 0o600)
    return str(path)


def _add_target(c, rec, name="ck", default=True) -> int:
    line = " ".join(rec.host_ed.export_public_key().decode().split()[:2])
    page = c.get("/targets").text
    data = {"csrf_token": token(page, "/targets/new"), "name": name, "host": "127.0.0.1", "port": str(rec.port),
            "username": "root", "host_key": line}
    if default:
        data["push_default"] = "1"
    assert c.post("/targets/new", data=data).status_code == 303
    with c.app.state.pk.engine.connect() as conn:
        return [r.id for r in sshtargets.all_rows(conn) if r.name == name][0]


@pytest.fixture
def site(settings_factory, tmp_path, rec):
    npm = scenario.npm()
    path = _client_key(tmp_path, rec.client)
    c = make_client(settings_factory(**ENV, SSH_KEY_FILE=path), npm_transport=npm.transport(), trust=trust(),
                    spawn=lambda w: w(), probe=FakeProbe(npm), sleep=lambda s: None)
    setup_account(c)
    target = _add_target(c, rec)
    rec.answer = real_answer
    return c, npm, rec, target


def upload(c, ticks=(), **fields):
    page = c.get("/certificates").text
    data = {"csrf_token": token(page, "/certificates/upload"), "name": "", "certificate": pem(leaf(days_left=150)),
            "chain": chain_pem(), "key": KEY}
    data.update({f"ssh_{t}": "1" for t in ticks})
    data.update(fields)
    return c.post("/certificates/upload", data=data)


def pushes(c):
    with c.app.state.pk.engine.connect() as conn:
        return sshdeliver.recent(conn, 50)


def everything_stored(c) -> str:
    """Every value in every table, as text."""
    out = []
    with c.app.state.pk.engine.connect() as conn:
        for t in ALL_TABLES:
            out += [repr(tuple(r)) for r in conn.execute(text(f"SELECT * FROM {t}"))]
    return "\n".join(out)


# --- after an upload ------------------------------------------------------------------------------

def test_upload_form_ticks_default_targets(site, rec):
    c, _npm, _rec, target = site
    other = _add_target(c, rec, name="spare", default=False)
    page = c.get("/certificates").text
    assert f'name="ssh_{target}" value="1" checked' in page
    assert f'name="ssh_{other}" value="1">' in page


def test_upload_then_push(site, caplog):
    c, npm, rec, target = site
    caplog.set_level(logging.DEBUG)
    r = upload(c, ticks=[target])
    assert r.status_code == 303
    [p] = pushes(c)
    assert p.cert_action_id is not None and not p.running
    [res] = p.results
    assert (res.color, res.kind, res.target_name) == ("green", "ok", "ck")
    assert rec.received[-1].decode().startswith(pem(leaf(days_left=150)).split("\n")[0])
    assert KEY_LINE in rec.received[-1].decode()                     # the key reached the receiver ...
    assert KEY_LINE not in everything_stored(c)                      # ... and nothing else
    assert KEY_LINE not in caplog.text
    with c.app.state.pk.engine.connect() as conn:
        row = sshtargets.get(conn, target)
    assert row.last_sha256 == p.sha256 and row.last_not_after == p.not_after
    page = c.get(r.headers["location"]).text                          # the switch page
    assert "push-summary" in page and f"/pushes/{p.id}" in page
    detail = c.get(f"/pushes/{p.id}").text
    assert "ck" in detail and f"ok {p.not_after:%Y-%m-%dT%H:%M:%SZ} {p.sha256}" in detail
    assert 'http-equiv="refresh"' not in detail


def test_upload_without_ticks_pushes_nothing(site):
    c, _npm, rec, _target = site
    assert upload(c).status_code == 303
    assert pushes(c) == [] and rec.sessions == 0


def test_upload_needs_a_usable_client_key(settings_factory, tmp_path, rec):
    npm = scenario.npm()
    c = make_client(settings_factory(**ENV, SSH_KEY_FILE=str(tmp_path / "missing")), npm_transport=npm.transport(),
                    trust=trust(), spawn=lambda w: w(), probe=FakeProbe(npm), sleep=lambda s: None)
    setup_account(c)
    target = _add_target(c, rec)
    before = len(npm.certs)
    r = upload(c, ticks=[target])
    assert r.status_code == 400 and "upload-problems" in r.text
    assert len(npm.certs) == before and pushes(c) == []               # nothing uploaded either


def test_key_too_big_for_targets_stops_before_npm(site):
    """RSA above 4096 bits: NPM would take it, the targets would not."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_keys
    from cryptography.x509 import (
        CertificateBuilder,
        DNSName,
        Name,
        NameAttribute,
        SubjectAlternativeName,
        random_serial_number,
    )
    from cryptography.x509.oid import NameOID

    from certgen import ca
    c, npm, rec, target = site
    big = rsa_keys.generate_private_key(65537, 4160)
    _root, inter, int_key = ca()
    from datetime import UTC, datetime
    now = datetime.now(UTC)
    cert = (CertificateBuilder().subject_name(Name([NameAttribute(NameOID.COMMON_NAME, "*.example.org")]))
            .issuer_name(inter.subject).public_key(big.public_key()).serial_number(random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=150))
            .add_extension(SubjectAlternativeName([DNSName("*.example.org")]), critical=False)
            .sign(int_key, hashes.SHA256()))
    key = big.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    before = len(npm.certs)
    r = upload(c, ticks=[target], certificate=pem(cert), key=key)
    assert r.status_code == 400 and "upload-problems" in r.text
    assert len(npm.certs) == before and rec.sessions == 0
    assert upload(c, certificate=pem(cert), key=key).status_code == 303     # without ticks it goes to NPM


def test_unknown_or_removed_target_is_refused(site):
    c, npm, rec, target = site
    before = len(npm.certs)
    assert upload(c, ticks=[target, 999]).status_code == 400
    assert len(npm.certs) == before and rec.sessions == 0


@pytest.mark.parametrize("extra", [{"ssh_0": "1"}, {"ssh_x": "1"}, {"other": "1"},
                                   {f"ssh_{i}": "1" for i in range(1, 52)}])
def test_upload_form_fields_stay_strict(site, extra):
    c, npm, _rec, _target = site
    before = len(npm.certs)
    assert upload(c, **extra).status_code == 400
    assert len(npm.certs) == before


def test_red_and_yellow_results_are_shown(site):
    c, _npm, rec, target = site
    rec.answer = lambda command, data: (1, b"refused: the names do not cover ck.example.org\n")
    upload(c, ticks=[target])
    p = pushes(c)[0]
    assert (p.results[0].color, p.results[0].kind) == ("red", "refused")
    page = c.get(f"/pushes/{p.id}").text
    assert "the names do not cover ck.example.org" in page and "/targets/push" in page
    with c.app.state.pk.engine.connect() as conn:
        assert sshtargets.get(conn, target).last_sha256 is None           # only ok/unchanged are recorded


# --- the form "push to SSH targets" -----------------------------------------------------------------

def push_form(c, ticks, **fields):
    page = c.get("/targets/push").text
    data = {"csrf_token": token(page, "/targets/push"), "certificate": pem(leaf(days_left=150)),
            "chain": chain_pem(), "key": KEY}
    data.update({f"ssh_{t}": "1" for t in ticks})
    data.update(fields)
    return c.post("/targets/push", data=data)


def test_push_form_sends_without_npm(site):
    c, npm, rec, target = site
    before = len(npm.certs)
    r = push_form(c, [target])
    assert r.status_code == 303 and r.headers["location"].startswith("/pushes/")
    assert len(npm.certs) == before
    p = pushes(c)[0]
    assert p.cert_action_id is None and p.results[0].kind == "ok"
    assert KEY_LINE not in everything_stored(c)


def test_push_form_preselects_one_target(site, rec):
    c, _npm, _rec, target = site
    other = _add_target(c, rec, name="spare", default=False)
    page = c.get(f"/targets/push?target={other}").text
    assert f'name="ssh_{other}" value="1" checked' in page and f'name="ssh_{target}" value="1">' in page


@pytest.mark.parametrize(("ticks", "fields"), [
    ([], {}),                                                         # no target
    (["T"], {"key": key_pem("ec")}),                                  # key does not fit
    (["T"], {"chain": ""}),                                           # chain incomplete
    (["T"], {"certificate": pem(leaf(days_left=-1))}),                # expired
])
def test_push_form_checks(site, ticks, fields):
    c, _npm, rec, target = site
    r = push_form(c, [target if t == "T" else t for t in ticks], **fields)
    assert r.status_code == 400 and "push-problems" in r.text
    assert pushes(c) == [] and rec.sessions == 0
    assert KEY_LINE not in r.text


def test_push_form_token_origin_and_body_rules(site):
    c, _npm, rec, target = site
    page = c.get("/targets/push").text
    data = {"csrf_token": token(page, "/targets/push"), "certificate": pem(leaf(days_left=150)),
            "chain": chain_pem(), "key": KEY, f"ssh_{target}": "1"}
    assert c.post("/targets/push", data={**data, "csrf_token": "x"}).status_code == 403
    assert c.post("/targets/push", data=data, headers={"Origin": "http://evil.example.org"}).status_code == 403
    multipart = c.post("/targets/push", files={"key": ("k", KEY)}, data={"csrf_token": data["csrf_token"]})
    assert multipart.status_code == 415
    assert c.post("/targets/push", data={**data, "name": "x"}).status_code == 400   # no field of the upload form
    assert pushes(c) == [] and rec.sessions == 0


def test_push_pages_need_sign_in(site):
    c, _npm, _rec, target = site
    push_form(c, [target])
    p = pushes(c)[0]
    c.cookies.clear()
    for path in ("/targets/push", f"/pushes/{p.id}"):
        assert c.get(path).headers["location"] == "/login"
    assert c.post("/targets/push", data={}).headers["location"] == "/login"


@pytest.mark.parametrize("path", ["/pushes/999", "/pushes/abc", "/pushes/1.0", "/pushes/0"])
def test_unknown_push_is_404(site, path):
    c, _npm, _rec, _target = site
    assert c.get(path).status_code == 404


# --- background, recovery ---------------------------------------------------------------------------

def test_running_push_refreshes_and_is_recovered_after_a_stop(settings_factory, tmp_path, rec):
    """The job never runs (as if the process stopped): the page refreshes itself; the next
    start marks the target 'not delivered'."""
    npm = scenario.npm()
    settings = settings_factory(**ENV, SSH_KEY_FILE=_client_key(tmp_path, rec.client))
    c = make_client(settings, npm_transport=npm.transport(), trust=trust(), spawn=lambda w: None,
                    probe=FakeProbe(npm), sleep=lambda s: None)
    setup_account(c)
    target = _add_target(c, rec)
    push_form(c, [target])
    p = pushes(c)[0]
    assert p.running and 'http-equiv="refresh"' in c.get(f"/pushes/{p.id}").text
    make_client(settings, npm_transport=npm.transport(), trust=trust())    # a new start on the same database
    p = pushes(c)[0]
    assert not p.running and (p.results[0].color, p.results[0].kind) == ("yellow", "not_delivered")
    assert rec.sessions == 0


def test_target_removed_before_its_turn(site):
    c, _npm, rec, target = site
    c.app.state.pk.spawn = lambda w: None
    push_form(c, [target])
    sshtargets.remove(c.app.state.pk.engine, target)
    p = pushes(c)[0]
    sshdeliver.run(c.app.state.pk.engine, p.id, Secret("x"), None,
                   push=lambda *a: pytest.fail("pushed to a removed target"))
    p = pushes(c)[0]
    assert p.results[0].kind == "not_delivered" and rec.sessions == 0


def test_unexpected_error_in_one_target_does_not_stop_the_others(site, rec):
    c, _npm, _rec, target = site
    second = _add_target(c, rec, name="second")
    calls = []

    def push(t, key, payload):
        calls.append(t.name)
        if t.name == "ck":
            raise RuntimeError("boom")
        from proxykeep import sshpush
        return sshpush.push(t, key, payload)

    c.app.state.pk.push = push
    push_form(c, [target, second])
    res = {r.target_name: (r.color, r.kind) for r in pushes(c)[0].results}
    assert res == {"ck": ("yellow", "lost"), "second": ("green", "ok")} and calls == ["ck", "second"]


# --- targets page ---------------------------------------------------------------------------------

def test_targets_page_marks_targets_older_than_npm(site):
    c, npm, rec, target = site
    page = c.get("/targets").text
    assert f'data-pk-older="{target}"' in page                          # nothing confirmed yet
    from datetime import datetime
    far = datetime(2099, 1, 1)
    rec.answer = lambda command, data: (0, answer_for(data, not_after=far))
    push_form(c, [target])
    page = c.get("/targets").text
    assert f'data-pk-older="{target}"' not in page and "pushes-table" in page


def test_push_rows_need_no_delete(site):
    """The log only grows: no DELETE in sshdeliver."""
    import inspect

    from proxykeep import sshdeliver as module
    assert "delete(" not in inspect.getsource(module)
    c, _npm, _rec, target = site
    push_form(c, [target])
    with c.app.state.pk.engine.connect() as conn:
        assert conn.execute(ssh_push_target.select()).first().status == "done"


def test_push_form_takes_a_body_like_the_upload(site):
    """More than a plain form (64 KiB) is allowed for a signed-in session, as for an upload:
    the check answers, not the body limit."""
    c, _npm, rec, target = site
    r = push_form(c, [target], chain=chain_pem() + "\n" * (100 * 1024))
    assert r.status_code == 400 and "push-problems" in r.text


@pytest.mark.parametrize("word", ["ok", "unchanged"])
def test_answer_for_another_certificate_is_red(site, word):
    """The receiver confirms a certificate, but not the one sent: red, and not recorded."""
    c, _npm, rec, target = site
    rec.answer = lambda command, data: (0, f"{word} 2027-06-25T12:00:00Z {'ab' * 32}\n".encode())
    push_form(c, [target])
    [res] = pushes(c)[0].results
    assert (res.color, res.kind) == ("red", "mismatch")
    with c.app.state.pk.engine.connect() as conn:
        assert sshtargets.get(conn, target).last_sha256 is None
    assert "SHA-256" in c.get(f"/pushes/{pushes(c)[0].id}").text


def test_unchanged_for_the_same_certificate_is_green(site):
    c, _npm, rec, target = site
    rec.answer = lambda command, data: (0, answer_for(data, word="unchanged"))
    push_form(c, [target])
    assert pushes(c)[0].results[0].kind == "unchanged"

