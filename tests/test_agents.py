# SPDX-License-Identifier: GPL-3.0-or-later
"""Agent targets (stage 3d), the side of ProxyKeep: pairing, parcels that only the target's
token opens, what waits for whom, and the HTTPS port – the latter as a real server that a
client made of the standard library talks to, as the agent is one."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import os
import secrets
import socket
import ssl
import stat
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from sqlalchemy import insert, select, text
from sshhelp import answer_for

from proxykeep import config, sshpush
from proxykeep.agents import deliver, server, targets
from proxykeep.agents.vault import Vault
from proxykeep.config import ConfigError
from proxykeep.db import migrate
from proxykeep.db.tables import agent_delivery, agent_target
from proxykeep.privdir import LOCKED, MISSING, UNREADABLE, KeyStoreError
from proxykeep.secret import Secret

from certgen import chain_pem, key_pem, leaf, pem
from webhelp import make_client

NOW = datetime(2027, 1, 1, 12, 0, 0)
KEY = key_pem("rsa")
SAID = targets.Agent("192.0.2.45", "svc", "0.5.0")


def bundle(**kw):
    cert = leaf(**kw)
    payload = sshpush.bundle(pem(cert), chain_pem(), Secret(KEY))
    return payload, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(), cert.not_valid_after_utc


class Site:
    def __init__(self, engine, folder):
        self.engine, self.folder, self.vault = engine, folder, Vault(str(folder))
        self.store = self.vault.store_id()

    def add(self, name="svc", paired=True):
        target_id = targets.add(self.engine, name, True)
        return (target_id, self.pair(target_id)) if paired else (target_id, None)

    def pair(self, target_id, token=None, now=NOW):
        token = token or secrets.token_urlsafe(32)
        code = targets.new_code(self.engine, target_id, now)
        row, fresh = targets.pair(self.engine, self.store, code, token, SAID, now)
        assert row.id == target_id and fresh
        return token

    def rows(self):
        with self.engine.connect() as conn:
            return targets.all_rows(conn)

    def offer(self, now=NOW, rows=None, **kw):
        payload, sha, until = bundle(**kw)
        ids = deliver.offer(self.engine, self.vault, self.rows() if rows is None else rows, payload, name="wild",
                            sha256=sha, not_after=until, actor="admin", now=now)
        return ids, payload, sha

    def fetch(self, token, now=NOW, **kw):
        row = targets.sign_in(self.engine, self.store, token, SAID, now)
        return deliver.fetch(self.engine, self.vault, row, token, now=now, **kw)

    def report(self, token, delivery_id, status, line, now=NOW):
        row = targets.sign_in(self.engine, self.store, token, SAID, now)
        return deliver.report(self.engine, self.vault, row, delivery_id, status, line, now)

    def log(self, delivery_id):
        with self.engine.connect() as conn:
            return next(d for d in deliver.recent(conn) if d.id == delivery_id)


@pytest.fixture
def site(engine, tmp_path):
    migrate.migrate(engine)
    return Site(engine, tmp_path)


# --- pairing ---------------------------------------------------------------------------------------

def test_a_code_works_once_and_for_an_hour(site):
    target_id, _ = site.add(paired=False)
    code, token = targets.new_code(site.engine, target_id, NOW), secrets.token_urlsafe(32)
    other = secrets.token_urlsafe(32)
    with pytest.raises(targets.Denied):
        targets.pair(site.engine, site.store, code, token, SAID, NOW + timedelta(hours=1, seconds=1))
    row, fresh = targets.pair(site.engine, site.store, code, token, SAID, NOW + timedelta(minutes=59))
    assert fresh and row.paired and (row.address, row.hostname, row.version) == ("192.0.2.45", "svc", "0.5.0")
    with pytest.raises(targets.Denied):
        targets.pair(site.engine, site.store, code, other, SAID, NOW)
    assert targets.sign_in(site.engine, site.store, token, SAID).id == target_id


def test_a_new_code_ends_the_one_before(site):
    target_id, _ = site.add(paired=False)
    first, second = (targets.new_code(site.engine, target_id, NOW) for _ in range(2))
    with pytest.raises(targets.Denied):
        targets.pair(site.engine, site.store, first, secrets.token_urlsafe(32), SAID, NOW)
    assert targets.pair(site.engine, site.store, second, secrets.token_urlsafe(32), SAID, NOW)[1]


def test_a_lost_answer_is_repaired_by_asking_again(site):
    target_id, _ = site.add(paired=False)
    code, token = targets.new_code(site.engine, target_id, NOW), secrets.token_urlsafe(32)
    row, _ = targets.pair(site.engine, site.store, code, token, SAID, NOW)
    again, fresh = targets.pair(site.engine, site.store, code, token, SAID, NOW)
    assert not fresh and again.public_key == row.public_key


def test_the_line_pasted_again_keeps_what_waits(site):
    target_id, token = site.add()
    [delivery], payload, _ = site.offer()
    code = targets.new_code(site.engine, target_id, NOW)
    _, fresh = targets.pair(site.engine, site.store, code, token, SAID, NOW)
    assert not fresh
    assert site.fetch(token).payload.reveal() == payload.reveal()
    with pytest.raises(targets.Denied):                                     # the code is used up all the same
        targets.pair(site.engine, site.store, code, secrets.token_urlsafe(32), SAID, NOW)


def test_one_token_for_one_target(site):
    _, token = site.add("one")
    two, _ = site.add("two", paired=False)
    code = targets.new_code(site.engine, two, NOW)
    with pytest.raises(targets.Denied):
        targets.pair(site.engine, site.store, code, token, SAID, NOW)
    with pytest.raises(targets.Denied):                                     # also from another folder
        targets.pair(site.engine, "0" * 32, code, token, SAID, NOW)


def test_neither_code_nor_token_is_stored(site):
    target_id, token = site.add()
    code = targets.new_code(site.engine, target_id, NOW)
    with site.engine.connect() as conn:
        row = conn.execute(select(agent_target)).first()
    assert row.token_sha256 == hashlib.sha256(token.encode()).hexdigest()
    assert not any(secret in str(value) for value in row for secret in (code, token))


@pytest.mark.parametrize("token", ["", "x" * 43 + "\n", "x" * 42, "ü" * 43])
def test_what_is_no_token_is_refused(site, token):
    site.add()
    with pytest.raises(targets.Denied):
        targets.sign_in(site.engine, site.store, token, SAID)


def test_a_removed_target_is_signed_out(site):
    target_id, token = site.add()
    [delivery], _, _ = site.offer()
    assert targets.remove(site.engine, target_id)
    deliver.close_open(site.engine, site.vault, target_id, deliver.REMOVED)
    with pytest.raises(targets.Denied):
        targets.sign_in(site.engine, site.store, token, SAID)
    assert site.vault.parcels() == [] and site.log(delivery).kind == "removed"
    assert targets.new_code(site.engine, target_id) is None
    with site.engine.connect() as conn:
        row = conn.execute(select(agent_target)).first()
    assert (row.token_sha256, row.public_key, row.wrapped_key, row.code_sha256) == (None,) * 4


def test_another_data_folder_does_not_know_the_token(site, tmp_path):
    """Two containers on one database: only the one with the parcels and the identity serves."""
    _, token = site.add()
    with pytest.raises(targets.Denied):
        targets.sign_in(site.engine, Vault(str(tmp_path / "other")).store_id() if (tmp_path / "other").mkdir() is None
                        else "", token, SAID)


def test_names(site):
    assert targets.add(site.engine, "Straße", True)
    assert targets.add(site.engine, "STRASSE", True) is None
    with site.engine.connect() as conn:
        assert [p.key for p in targets.check_name("strasse", conn)[1]] == ["targets.err.name_taken"]
        assert targets.check_name("  a\tb ", conn) == ("a b", [])


def test_sign_of_life_is_written_once_a_minute(site):
    _, token = site.add()

    def seen():
        return site.rows()[0].seen_at.replace(tzinfo=None)
    for seconds, wanted in ((30, 0), (61, 61), (90, 61)):
        targets.sign_in(site.engine, site.store, token, SAID, NOW + timedelta(seconds=seconds))
        assert seen() == NOW + timedelta(seconds=wanted)
    moved = targets.Agent("192.0.2.46", "svc", "0.5.0")
    targets.sign_in(site.engine, site.store, token, moved, NOW + timedelta(seconds=95))
    assert seen() == NOW + timedelta(seconds=95) and site.rows()[0].address == "192.0.2.46"
    targets.sign_in(site.engine, site.store, token, moved, NOW - timedelta(days=2))       # the clock was ahead
    assert seen() == NOW - timedelta(days=2)


# --- parcels on the disk -----------------------------------------------------------------------------

def test_nothing_on_the_disk_or_in_the_database_shows_the_key(site, tmp_path):
    _, token = site.add()
    _, payload, _ = site.offer()
    lines = [x for x in payload.reveal().splitlines() if len(x) > 40]
    folder = tmp_path / "agents"
    files = {f.name: f.read_bytes() for f in folder.iterdir()}
    assert "parcel-1.bin" in files
    with site.engine.connect() as conn:
        rows = [str(tuple(r)) for t in (agent_target, agent_delivery) for r in conn.execute(select(t))]
    everything = b"".join(files.values()) + "".join(rows).encode()
    assert not any(x.encode() in everything for x in lines) and token.encode() not in everything
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert {stat.S_IMODE(f.stat().st_mode) for f in folder.iterdir()} == {0o600}


def test_a_parcel_opens_only_with_its_token_in_its_place(site, tmp_path):
    a, token = site.add("a")
    b, token_b = site.add("b")
    ids, payload, sha = site.offer()
    row = {r.id: r for r in site.rows()}
    place = dict(zip((a, b), ids, strict=True))

    def open_(target, delivery, sha256, key_of, tok):
        r = row[key_of]
        return site.vault.open(target, delivery, sha256, r.public_key, r.wrapped_key, tok)
    assert open_(a, place[a], sha, a, token).reveal() == payload.reveal()
    wrong = [(a, place[a], sha, a, token_b), (a, place[a], "0" * 64, a, token), (b, place[a], sha, a, token),
             (a, place[b], sha, a, token)]
    for args in wrong:
        with pytest.raises(KeyStoreError) as exc:
            open_(*args)
        assert exc.value.code == LOCKED
    path = tmp_path / "agents" / f"parcel-{place[a]}.bin"
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 1
    path.write_bytes(data)
    with pytest.raises(KeyStoreError) as exc:
        open_(a, place[a], sha, a, token)
    assert exc.value.code == LOCKED
    path.unlink()
    with pytest.raises(KeyStoreError) as exc:
        open_(a, place[a], sha, a, token)
    assert exc.value.code == MISSING


def test_the_largest_pair_fits(site):
    _, token = site.add()
    text_ = "x" * sshpush.MAX_BUNDLE
    deliver.offer(site.engine, site.vault, site.rows(), Secret(text_), name="n", sha256="0" * 64,
                  not_after=datetime(2027, 6, 1, tzinfo=UTC), actor="", now=NOW)
    assert site.fetch(token).payload.reveal() == text_


def test_identity_is_made_once_and_never_replaced(tmp_path):
    vault = Vault(str(tmp_path))
    one, two = vault.identity(), Vault(str(tmp_path)).identity()
    assert one == two
    data = (tmp_path / "agents" / "identity.pem").read_bytes()
    cert = x509.load_pem_x509_certificate(data)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert one.sha256 == hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert one.key_pin == base64.b64encode(hashlib.sha256(spki).digest()).decode()
    (tmp_path / "agents" / "identity.pem").write_bytes(data[: len(data) // 2])
    with pytest.raises(KeyStoreError) as exc:
        vault.identity()
    assert exc.value.code == UNREADABLE
    (tmp_path / "agents" / "identity.pem").rename(tmp_path / "elsewhere.pem")
    (tmp_path / "agents" / "identity.pem").symlink_to(tmp_path / "elsewhere.pem")
    with pytest.raises(KeyStoreError) as exc:
        vault.identity()
    assert exc.value.code == UNREADABLE and (tmp_path / "agents" / "identity.pem").is_symlink()


# --- what waits for whom -------------------------------------------------------------------------------

def test_a_delivery_from_offer_to_green(site):
    _, token = site.add()
    [delivery], payload, sha = site.offer()
    assert site.log(delivery).status == "waiting" and site.log(delivery).color is None
    parcel = site.fetch(token)
    assert (parcel.delivery_id, parcel.sha256, parcel.payload.reveal()) == (delivery, sha, payload.reveal())
    line = answer_for(payload.reveal().encode())
    assert site.report(token, delivery, 0, line).color == "green"
    done, row = site.log(delivery), site.rows()[0]
    assert (done.status, done.color, done.kind, done.tries) == ("done", "green", "ok", 1)
    assert row.last_sha256 == sha and row.last_not_after == done.not_after
    assert site.vault.parcels() == [] and site.fetch(token) is None
    assert site.report(token, delivery, 1, b"refused: late\n") is None and site.log(delivery).color == "green"


@pytest.mark.parametrize(("status", "line", "color", "kind"), [
    (1, b"refused: the key does not fit\n", "red", "refused"),
    (2, b"error: reload failed\n", "red", "error"),
    (127, b"", "yellow", "transport"),
    (0, b"something else\n", "red", "unparsed"),
    (0, b"ok 2027-06-01T00:00:00Z " + b"0" * 64 + b"\n", "red", "mismatch"),
])
def test_anything_but_green_is_tried_again(site, status, line, color, kind):
    _, token = site.add()
    [delivery], payload, _ = site.offer()
    at = NOW
    for n, wait in enumerate([10, 60, 360, 1440, 1440], 1):
        assert site.fetch(token, at).delivery_id == delivery
        assert site.report(token, delivery, status, line, at).color == color
        log = site.log(delivery)
        assert (log.status, log.color, log.kind, log.tries) == ("waiting", color, kind, n)
        assert site.fetch(token, at + timedelta(minutes=wait) - timedelta(seconds=1)) is None
        at += timedelta(minutes=wait)
    assert site.rows()[0].last_sha256 is None
    site.fetch(token, at)
    assert site.report(token, delivery, 0, answer_for(payload.reveal().encode(), "unchanged"), at).kind == "unchanged"
    assert site.log(delivery).status == "done"


def test_by_hand_it_does_not_wait(site):
    _, token = site.add()
    [delivery], _, _ = site.offer()
    assert site.fetch(token) and site.fetch(token) is None
    assert site.fetch(token, at_once=True).delivery_id == delivery


def test_a_clock_that_was_ahead_holds_nothing_back(site):
    _, token = site.add()
    site.offer()
    assert site.fetch(token, NOW + timedelta(days=20))
    assert site.fetch(token, NOW + timedelta(minutes=1))


def test_a_newer_certificate_takes_the_place(site):
    _, token = site.add()
    [old], first, _ = site.offer(days_left=60)
    assert site.fetch(token).delivery_id == old
    [new], second, sha = site.offer(days_left=120)
    assert site.log(old).kind == "replaced" and site.vault.parcels() == [new]
    # the agent was at it: what it says about the target counts, the log row stays closed
    assert site.report(token, old, 0, answer_for(first.reveal().encode())).color == "green"
    assert site.log(old).kind == "replaced" and site.rows()[0].last_sha256 != sha
    assert site.fetch(token).payload.reveal() == second.reveal()


def test_paired_anew_the_old_parcel_is_closed(site):
    target_id, _ = site.add()
    [delivery], _, _ = site.offer()
    token = site.pair(target_id)
    assert site.fetch(token) is None                                    # cannot be opened with the new token
    assert site.log(delivery).kind == "lost" and site.vault.parcels() == []


def test_paired_anew_or_removed_while_the_parcel_is_written(site, monkeypatch):
    a, _ = site.add("a")
    b, _ = site.add("b")
    put = Vault.put

    def slow(self, target_id, *args):
        put(self, target_id, *args)
        if target_id == a:
            site.pair(a)
        else:
            targets.remove(site.engine, b)
    monkeypatch.setattr(Vault, "put", slow)
    ids, _, _ = site.offer()
    assert [site.log(i).status for i in ids] == ["done", "done"] and site.vault.parcels() == []


def test_not_paired_and_another_folder(site):
    site.add("new", paired=False)
    site.add("elsewhere")
    with site.engine.begin() as conn:
        conn.execute(text("UPDATE agent_target SET store = :s WHERE name = 'elsewhere'"), {"s": "0" * 32})
    ids, _, _ = site.offer()
    assert {site.log(i).kind for i in ids} == {"not_paired"} and site.vault.parcels() == []
    assert all(site.log(i).color == "yellow" and site.log(i).finished_at for i in ids)


def test_a_full_disk_is_told(site, monkeypatch):
    site.add()

    def full(*args):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(os, "fsync", full)
    [delivery], _, _ = site.offer()
    assert (site.log(delivery).status, site.log(delivery).kind) == ("done", "unwritable")


def test_expired_is_not_handed_out(site):
    _, token = site.add()
    [delivery], _, _ = site.offer(days_left=60)
    later = site.log(delivery).not_after.replace(tzinfo=None) + timedelta(seconds=1)
    assert site.fetch(token, later) is None
    assert site.log(delivery).kind == "expired" and site.vault.parcels() == []


def test_sweep(site):
    """What a stopped process left: half a delivery, a parcel without a row, an expired one."""
    site.add()
    [waits], _, _ = site.offer()
    (site.folder / "agents" / "parcel-77.bin").write_bytes(b"left over")
    with site.engine.begin() as conn:
        for minutes in (1, -1, 11, -11):
            conn.execute(insert(agent_delivery).values(
                target_id=1, target_name="svc", name="n", sha256="0" * 64, not_after=NOW + timedelta(days=30), actor="",
                status="new", tries=0, created_at=NOW - timedelta(minutes=minutes)))
    with site.engine.begin() as conn:
        conn.execute(insert(agent_delivery).values(
            id=90, target_id=1, target_name="svc", name="n", sha256="0" * 64, not_after=NOW + timedelta(days=30),
            actor="", status="done", tries=0, created_at=NOW))
    (site.folder / "agents" / "parcel-90.bin").write_bytes(b"over")
    deliver.sweep(site.engine, site.vault, NOW)
    assert site.vault.parcels() == [waits, 77]                             # 77: perhaps of another database
    os.utime(site.folder / "agents" / "parcel-77.bin", (0, 0))
    deliver.sweep(site.engine, site.vault, NOW)
    assert site.vault.parcels() == [waits]
    assert [site.log(waits + n).status for n in range(5)] == ["waiting", "new", "new", "done", "done"]
    deliver.sweep(site.engine, site.vault, NOW + timedelta(days=300))
    assert site.vault.parcels() == [] and site.log(waits).kind == "expired"


def test_half_a_delivery_is_closed_at_the_next_start(site, monkeypatch):
    site.add()

    def killed(*args):
        raise KeyboardInterrupt
    monkeypatch.setattr(Vault, "put", killed)
    with pytest.raises(KeyboardInterrupt):
        site.offer()
    deliver.sweep(site.engine, site.vault, NOW + timedelta(seconds=5))
    assert site.log(1).status == "new"                                      # another container may be at it
    with site.engine.begin() as conn:
        conn.execute(text("UPDATE agent_target SET store = :s"), {"s": "0" * 32})
    deliver.sweep(site.engine, site.vault, NOW + timedelta(seconds=5), start=True)
    assert site.log(1).status == "new"
    with site.engine.begin() as conn:
        conn.execute(text("UPDATE agent_target SET store = :s"), {"s": site.store})
    deliver.sweep(site.engine, site.vault, NOW + timedelta(seconds=5), start=True)
    assert (site.log(1).status, site.log(1).kind) == ("done", "lost")


def test_a_late_answer_does_not_turn_the_target_back(site):
    _, token = site.add()
    [old], first, _ = site.offer(days_left=60)
    site.fetch(token)
    [new], second, sha = site.offer(days_left=120)
    site.fetch(token)
    assert site.report(token, new, 0, answer_for(second.reveal().encode())).color == "green"
    site.report(token, old, 0, answer_for(first.reveal().encode()), NOW + timedelta(hours=1))
    row = site.rows()[0]
    assert row.last_sha256 == sha and row.last_at.replace(tzinfo=None) == NOW


@pytest.mark.parametrize("change", ["removed", "paired"])
def test_nothing_is_handed_out_once_the_target_has_changed(site, change):
    target_id, token = site.add()
    site.offer()
    row = targets.sign_in(site.engine, site.store, token, SAID, NOW)
    if change == "removed":
        targets.remove(site.engine, target_id)
    else:
        site.pair(target_id)
    assert deliver.fetch(site.engine, site.vault, row, token, now=NOW) is None


def test_deleting_twice_at_a_time_is_quiet(site, monkeypatch, caplog):
    site.add()
    [delivery], _, _ = site.offer()
    path, unlink = site.folder / "agents" / f"parcel-{delivery}.bin", os.unlink

    def quicker(name, **kw):
        unlink(path)
        return unlink(name, **kw)
    monkeypatch.setattr(os, "unlink", quicker)
    site.vault.drop(delivery)
    assert site.vault.parcels() == [] and caplog.records == []


def test_a_parcel_left_from_a_restored_database_is_no_obstacle(site):
    _, token = site.add()
    path = site.folder / "agents" / "parcel-1.bin"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(b"left over")
    [delivery], payload, _ = site.offer()
    assert delivery == 1 and site.fetch(token).payload.reveal() == payload.reveal()


def test_two_requests_get_one_parcel(site):
    _, token = site.add()
    site.offer()
    row = targets.sign_in(site.engine, site.store, token, SAID, NOW)
    gate, got = threading.Barrier(2), []
    real = Vault.open

    class Both(Vault):
        def open(self, *args):
            gate.wait(5)
            return real(self, *args)
    vault = Both(str(site.folder))
    workers = [threading.Thread(target=lambda: got.append(deliver.fetch(site.engine, vault, row, token, now=NOW)))
               for _ in range(2)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(20)
    assert len(got) == 2 and sum(p is not None for p in got) == 1


def test_a_delivery_of_another_target_cannot_be_reported(site):
    _, token_a = site.add("a")
    _, token_b = site.add("b")
    ids, payload, _ = site.offer()
    site.fetch(token_a)
    line = answer_for(payload.reveal().encode())
    assert site.report(token_b, ids[0], 0, line) is None
    assert site.report(token_b, ids[1], 0, line) is None                  # its own, but never handed out
    assert [r.last_sha256 for r in site.rows()] == [None, None]


# --- the port ------------------------------------------------------------------------------------------

def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Port:
    """What the agent does, with the standard library only."""

    def __init__(self, port, pin):
        self.port, self.pin = port, pin

    def connect(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=context, timeout=10)
        conn.connect()
        assert hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() == self.pin
        return conn

    def __call__(self, path, body=None, token=None, method="POST", raw=None):
        conn = self.connect()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        conn.request(method, path, raw if raw is not None else json.dumps(body or {}), headers)
        r = conn.getresponse()
        data = r.read()
        assert r.getheader("server") is None and r.getheader("cache-control") == "no-store"
        conn.close()
        return r.status, json.loads(data) if data else None


@pytest.fixture
def port(settings_factory, tmp_path):
    client = make_client(settings_factory(AGENT_PORT=str(free_port()), LISTEN_HOST="127.0.0.1"))
    state = client.app.state.pk
    site = Site(state.engine, tmp_path)
    site.target, _ = site.add(paired=False)
    with client:
        assert state.agents.running
        yield site, Port(state.settings.agent_port, state.agents.identity().sha256), state
    assert not state.agents.running


def test_from_the_line_to_green_over_https(port, caplog):
    site, ask, _ = port
    caplog.set_level(logging.DEBUG)
    code, token = targets.new_code(site.engine, site.target), secrets.token_urlsafe(32)
    who = {"hostname": "svc<b>", "version": "0.5.0"}
    assert ask("/v1/pair", {"code": code, "token": token, **who}) == (200, {"name": "svc", "setup": None})
    assert site.rows()[0].hostname == "svc?b?" and site.rows()[0].address == "127.0.0.1"
    assert ask("/v1/fetch", who, token) == (204, None)
    [delivery], payload, sha = site.offer(now=targets.now_utc())
    status, got = ask("/v1/fetch", who, token)
    assert (status, got) == (200, {"delivery": delivery, "sha256": sha, "pem": payload.reveal()})
    assert ask("/v1/fetch", who, token)[0] == 204 and ask("/v1/fetch", {"now": True}, token)[0] == 200
    line = answer_for(payload.reveal().encode()).decode()
    assert ask("/v1/report", {"delivery": delivery, "exit": 0, "line": line}, token) == (204, None)
    assert site.log(delivery).color == "green" and site.rows()[0].last_sha256 == sha
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "connected from 127.0.0.1" in logged and "green" in logged
    assert token not in logged and code not in logged and KEY.splitlines()[5] not in logged


def test_paired_anew_over_https_closes_what_waited(port):
    site, ask, _ = port
    site.pair(site.target, now=targets.now_utc())
    [delivery], _, _ = site.offer(now=targets.now_utc())
    code, token = targets.new_code(site.engine, site.target), secrets.token_urlsafe(32)
    assert ask("/v1/pair", {"code": code, "token": token})[0] == 200
    assert site.log(delivery).kind == "reconnected" and site.vault.parcels() == []


def test_who_has_no_token_gets_nothing(port, caplog):
    site, ask, _ = port
    stranger = secrets.token_urlsafe(32)
    for path, body, token in (("/v1/fetch", {}, None), ("/v1/fetch", {}, stranger), ("/v1/report", {}, None),
                              ("/v1/report", {"delivery": 1, "exit": 0, "line": ""}, stranger),
                              ("/v1/pair", {"code": "x" * 22, "token": stranger}, None)):
        assert ask(path, body, token) == (403, None)
    refused = [r for r in caplog.records if "agent refused" in r.getMessage()]
    assert len(refused) == 1 and "from=127.0.0.1" in refused[0].getMessage()


def test_only_these_addresses(port):
    _, ask, _ = port
    for path, method in (("/", "GET"), ("/login", "GET"), ("/v1/pair", "GET"), ("/v1/pair/", "POST"),
                         ("/static/proxykeep.css", "GET"), ("/v1/pair", "HEAD"), ("/healthz", "GET")):
        assert ask(path, method=method)[0] == 404


@pytest.mark.parametrize(("raw", "status"), [
    (b"", 400), (b"[]", 400), (b"{", 400), (b"\xff", 400), (b"[" * 8000, 400), (b'{"code": 1, "token": "x"}', 400),
    (b" " * 9000, 413)])
def test_bodies(port, raw, status):
    assert port[1]("/v1/pair", raw=raw)[0] == status


@pytest.mark.parametrize("body", [
    {}, {"delivery": True, "exit": 0, "line": ""}, {"delivery": 2**40, "exit": 0, "line": ""},
    {"delivery": 1, "exit": 10**30, "line": ""}, {"delivery": 1, "exit": 0, "line": None}])
def test_reports_that_make_no_sense(port, body):
    site, ask, _ = port
    assert ask("/v1/report", body, site.pair(site.target, now=targets.now_utc()))[0] == 400


def test_an_error_inside_says_nothing(port, monkeypatch, caplog):
    site, ask, _ = port
    token = site.pair(site.target, now=targets.now_utc())

    def broken(*a, **kw):
        raise RuntimeError("holds " + token)
    monkeypatch.setattr(deliver, "fetch", broken)
    assert ask("/v1/fetch", {}, token) == (500, None)
    assert "RuntimeError" in caplog.text and token not in caplog.text


def test_a_slow_body_ends_and_leaves_room_for_others(port, monkeypatch):
    _, ask, _ = port
    monkeypatch.setattr(server, "BODY_TIMEOUT", 0.5)
    conn = ask.connect()
    conn.putrequest("POST", "/v1/pair")
    conn.putheader("Content-Length", "50")
    conn.endheaders(b"{")
    began = time.monotonic()
    assert ask("/v1/pair", {"code": "x" * 22, "token": "y" * 43})[0] == 403
    assert conn.getresponse().status == 408 and time.monotonic() - began < 5
    conn.close()


def test_a_slow_body_gives_its_place_back(port, monkeypatch):
    _, ask, _ = port
    monkeypatch.setattr(server, "GRACE", 0.1)
    monkeypatch.setattr(server, "BODY_TIMEOUT", 0.3)
    monkeypatch.setattr(server, "MAX_SLOW", 1)
    for _ in range(3):
        conn = ask.connect()
        conn.putrequest("POST", "/v1/pair")
        conn.putheader("Content-Length", "50")
        conn.endheaders(b"{")
        assert conn.getresponse().status == 408
        conn.close()


def test_too_many_at_a_time(port, monkeypatch):
    _, ask, _ = port
    monkeypatch.setattr(server, "MAX_REQUESTS", 1)
    conn = ask.connect()
    conn.putrequest("POST", "/v1/pair")
    conn.putheader("Content-Length", "50")
    conn.endheaders(b"{")
    time.sleep(0.3)
    assert ask("/v1/pair", {"code": "x" * 22, "token": "y" * 43})[0] == 503
    conn.close()
    end = time.monotonic() + 5
    while (status := ask("/v1/pair", {"code": "x" * 22, "token": "y" * 43})[0]) == 503 and time.monotonic() < end:
        time.sleep(0.05)
    assert status == 403                                                    # its place is free again


def test_slow_bodies_leave_room(port, monkeypatch):
    """As many slow bodies as there are places in all: a complete request still gets one."""
    site, ask, _ = port
    token = site.pair(site.target, now=targets.now_utc())
    monkeypatch.setattr(server, "MAX_REQUESTS", 8)
    monkeypatch.setattr(server, "MAX_SLOW", 4)
    conns = []
    for _ in range(8):
        conns.append(ask.connect())
        conns[-1].putrequest("POST", "/v1/pair")
        conns[-1].putheader("Content-Length", "50")
        conns[-1].endheaders(b"{")
    time.sleep(server.GRACE + 0.5)
    assert ask("/v1/fetch", {}, token)[0] == 204
    assert sorted(c.getresponse().status for c in conns) == [408] * 4 + [503] * 4
    for c in conns:
        c.close()


def test_noise_does_not_fill_the_log(port, caplog):
    _, ask, _ = port
    for _ in range(10):
        conn = ask.connect()
        conn.sock.sendall(b"\x00\x01 no http\r\n\r\n")
        conn.sock.recv(1000)
        conn.close()
        with socket.create_connection(("127.0.0.1", ask.port), 5) as plain:
            plain.sendall(b"GET / HTTP/1.1\r\n\r\n")
            plain.recv(1000)
    assert ask("/")[0] == 404
    assert len([r for r in caplog.records if r.levelno >= logging.WARNING]) == 1


def test_a_stuck_worker_does_not_hold_the_end(port, monkeypatch, caplog):
    site, ask, state = port
    token, gate = site.pair(site.target, now=targets.now_utc()), threading.Event()
    monkeypatch.setattr(deliver, "fetch", lambda *a, **kw: gate.wait(20))
    conn = ask.connect()
    conn.request("POST", "/v1/fetch", "{}", {"Authorization": f"Bearer {token}"})
    time.sleep(0.3)
    began = time.monotonic()
    state.agents.stop()
    assert time.monotonic() - began < 6 and not state.agents.running
    left = [t for t in threading.enumerate() if t.name.startswith("proxykeep-agent")]
    assert left and all(t.daemon for t in left)                             # the process may end
    gate.set()
    conn.close()
    assert not [r for r in caplog.records if r.exc_info]                    # no traceback per request
    assert state.agents.start()


def test_the_port_opens_only_with_a_target(settings_factory):
    client = make_client(settings_factory(AGENT_PORT=str(free_port()), LISTEN_HOST="127.0.0.1"))
    state = client.app.state.pk
    with client:
        assert not state.agents.running and state.agents.error is None
        targets.add(state.engine, "svc", True)
        assert state.agents.start_if_needed() and state.agents.start_if_needed() and state.agents.running


def test_a_taken_port_is_an_error_and_not_the_end(settings_factory):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        client = make_client(settings_factory(AGENT_PORT=str(s.getsockname()[1]), LISTEN_HOST="127.0.0.1"))
        state = client.app.state.pk
        targets.add(state.engine, "svc", True)
        with client:
            assert client.get("/healthz").status_code == 200
            assert not state.agents.running and "in use" in state.agents.error


def test_a_restart_keeps_everything(settings_factory, tmp_path):
    settings = settings_factory(AGENT_PORT=str(free_port()), LISTEN_HOST="127.0.0.1")
    client = make_client(settings)
    site = Site(client.app.state.pk.engine, tmp_path)
    target, _ = site.add(paired=False)
    with client:
        pin = client.app.state.pk.agents.identity().sha256
        token = site.pair(target, now=targets.now_utc())
        _, payload, _ = site.offer(now=targets.now_utc())
    with make_client(settings):
        status, got = Port(settings.agent_port, pin)("/v1/fetch", {}, token)
        assert status == 200 and got["pem"] == payload.reveal()


def test_settings():
    assert config.load({}).agent_port == 8439 and config.load({"AGENT_PORT": "0"}).agent_port == 0
    # an installation that has the port in use for its pages starts as before
    assert config.load({"LISTEN_PORT": "8439"}).agent_port == 0
    with pytest.raises(ConfigError, match="AGENT_PORT"):
        config.load({"LISTEN_PORT": "9000", "AGENT_PORT": "9000"})


def test_without_targets_nothing_is_written(settings_factory, tmp_path):
    with make_client(settings_factory(AGENT_PORT=str(free_port()), LISTEN_HOST="127.0.0.1")):
        assert not (tmp_path / "agents").exists()


def test_switched_off(settings_factory):
    client = make_client(settings_factory(AGENT_PORT="0"))
    targets.add(client.app.state.pk.engine, "svc", True)
    with client:
        assert not client.app.state.pk.agents.running
