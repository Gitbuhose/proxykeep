# SPDX-License-Identifier: GPL-3.0-or-later
"""The roll-out without a person (stage 4d), against SQLite and MySQL: from the expiry of the main
certificate to the proxy hosts and SSH targets, every way it can stop and go on, who has the last
word, and what the pages say."""

import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from test_orders import automatic, main_ends_in, make  # noqa: F401 - make is a fixture

from proxykeep import certs, config, runs, sshdeliver, sshpush, sshtargets
from proxykeep.acme import orders, rollout, worker
from proxykeep.certcheck import TrustStore
from proxykeep.db.tables import acme_rollout, cert_action, run_lock
from proxykeep.inventory import Inventory

from certgen import leaf, pem

AUTO = {"ACME_ROLLOUT": "auto"}
GOOD = {1, 2, 3, 4, 5, 11}               # hosts on the main certificate (26) that can be switched
LEFT = {7, 8}                            # nginx error; a name the certificate does not cover


def on(site, cert: int) -> set[int]:
    return {h["id"] for h in site.npm.hosts if h["certificate_id"] == cert}


def roll(site, order_id: int) -> rollout.Rollout | None:
    with site.engine.connect() as conn:
        return rollout.get(conn, order_id)


def all_runs(site) -> list[runs.Run]:
    with site.engine.connect() as conn:
        return runs.recent(conn)[::-1]


def again(site, order_id: int, times: int = 1) -> rollout.Rollout:
    """Let the time pass until the next try, and look."""
    for _ in range(times):
        r = roll(site, order_id)
        site.at = max(site.at, r.next_at)
        site.worker.tick()
    return roll(site, order_id)


def go(site, days: float = 15) -> int:
    """An automatic order until its certificate has arrived; the look that fetches it rolls it out."""
    main_ends_in(site, days)
    return site.drive(automatic(site).id, "fetched", "uploading", "uploaded").id


@pytest.fixture
def site(make):  # noqa: F811
    return make(AUTO)


class Targets:
    """SSH targets that answer as `answer` says (name -> Outcome or None for a good one)."""

    def __init__(self, make, tmp_path, *names, **kw):  # noqa: F811
        from test_push_web import asyncssh
        self.asyncssh, self.sent, self.answer = asyncssh, [], {}
        self.key = tmp_path / "ssh_key"
        self.key.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
        self.key.chmod(0o600)
        self.site = make({**AUTO, "SSH_KEY_FILE": str(self.key)}, push=self.push, **kw)
        for name in names:
            self.add(name)

    def add(self, name, ticked=True):
        line = self.asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().split()
        return sshtargets.add(self.site.engine, sshtargets.Checked(
            name=name, host="192.0.2.20", port=22, username="deploy"), " ".join(line[:2]), ticked)

    def push(self, target, client_key, payload):
        assert "PRIVATE KEY" in payload.reveal()
        self.sent.append(target.name)
        if self.answer.get(target.name):
            return self.answer[target.name]
        sha = certs.info(certs.load_all(payload.reveal())[0]).sha256.replace(":", "").lower()
        return sshpush.Outcome(sshpush.GREEN, "ok", f"ok {sha}", 0, sha256=sha)


@pytest.fixture
def targets(make, tmp_path):  # noqa: F811
    return lambda *names, **kw: Targets(make, tmp_path, *names, **kw)


# --- the way through ----------------------------------------------------------------------------

def test_setting():
    assert config.load({}).acme_rollout is False
    assert config.load({"ACME_ROLLOUT": "Auto"}).acme_rollout is True
    assert config.load({"ACME_ROLLOUT": "click", "ACME_RENEW_DAYS": "0"}).acme_rollout is False
    for env in ({"ACME_ROLLOUT": "yes"}, {"ACME_ROLLOUT": "auto", "ACME_RENEW_DAYS": "0"}):
        with pytest.raises(config.ConfigError):
            config.load(env)


def test_from_the_expiry_to_the_hosts(site, caplog):
    caplog.set_level("INFO")
    i = go(site)
    o, r = site.get(i), roll(site, i)
    assert o.status == "uploaded" and r.status == "done" and r.next_at is None and r.params == {"left": 2}
    assert on(site, o.npm_cert_id) == GOOD and on(site, 26) == LEFT
    (run,) = all_runs(site)
    assert (run.id, run.actor, run.status, run.hosts_done) == (r.run_id, "", "ok", 6)
    assert [c[2] for c in site.kw["probe"].calls] == ["app.example.org"]        # one host, probed
    assert site.settle(i).key_gone and site.keys() == []                        # no SSH target: at once
    assert "PRIVATE KEY" not in caplog.text
    # that was it: the new certificate is the main one now
    site.at += timedelta(hours=2)
    assert automatic(site).id == i and len(all_runs(site)) == 1


def test_not_without_the_setting(make):  # noqa: F811
    site = make()
    i = go(site)
    site.at += timedelta(days=3)
    automatic(site)
    assert site.get(i).status == "fetched" and roll(site, i) is None and all_runs(site) == []


def test_reissue_is_not_rolled_out(site):
    """The CA gave the old expiry again: switching every host for one day would be no gain."""
    site.ca.days = 16
    i = go(site)
    assert site.get(i).status == "fetched" and roll(site, i) is None and all_runs(site) == []


def test_ordered_by_hand_waits_for_the_time(site):
    """Early orders wait for a click until the main certificate ends soon; then nobody has to."""
    main_ends_in(site, 40)
    site.ca.days = 100
    i = site.start()
    site.drive(i, "fetched")
    automatic(site)
    assert site.get(i).status == "fetched" and roll(site, i) is None
    assert 'id="order-rolls"' in site.c.get(f"/orders/{i}").text
    site.at += timedelta(days=21)
    automatic(site)
    assert roll(site, i).status == "done" and on(site, 26) == LEFT


def test_certificate_for_other_names_is_not_rolled_out(site):
    """ACME_NAMES got one more name since the order: the old result would leave it out."""
    main_ends_in(site, 40)
    site.ca.days = 100
    i = site.start()
    site.drive(i, "fetched")
    site.settings = replace(site.settings, acme_names=(*site.settings.acme_names, "example.net"))
    site.restart()
    main_ends_in(site, 15)
    automatic(site)
    assert roll(site, i) is None and site.get(i).status == "fetched"


def test_put_into_npm_by_hand_and_forgotten(site):
    """A person may still be at it for a day; after that the switch comes by itself."""
    main_ends_in(site, 40)
    site.ca.days = 100
    i = site.start()
    site.drive(i, "fetched")
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}", name="mine")
    new = site.get(i).npm_cert_id
    main_ends_in(site, 15)
    site.at += timedelta(hours=23)
    automatic(site)
    assert roll(site, i) is None and on(site, new) == set()
    site.at += timedelta(hours=2)
    automatic(site)
    assert roll(site, i).status == "done" and on(site, new) == GOOD
    assert len(site.npm.uploads) == 1


def test_put_into_npm_by_hand_long_after_the_order(site):
    """The day counts from the click, not from the time the certificate was fetched."""
    main_ends_in(site, 40)
    site.ca.days = 100
    i = site.start()
    site.drive(i, "fetched")
    site.at += timedelta(days=19, hours=23)
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}", name="mine")
    with site.engine.begin() as conn:                         # the log takes the real time
        conn.execute(cert_action.update().values(finished_at=site.at.replace(tzinfo=None)))
    for hours, want in ((2, False), (21, False), (2, True)):
        site.at += timedelta(hours=hours)
        automatic(site)
        assert (roll(site, i) is not None) is want


def test_put_into_npm_by_hand_and_undone(site):
    """Somebody has switched with it and gone back: they know why."""
    main_ends_in(site, 40)
    site.ca.days = 100
    i = site.start()
    site.drive(i, "fetched")
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}", name="mine")
    new = site.get(i).npm_cert_id
    site.post("/switch", page=f"/switch?from=26&to={new}", cert_from="26", cert_to=str(new), host=["1", "2"])
    (run,) = all_runs(site)
    site.post(f"/runs/{run.id}/undo", page=f"/runs/{run.id}")
    main_ends_in(site, 15)
    site.at += timedelta(days=2)
    automatic(site)
    assert roll(site, i) is None and on(site, new) == set()


# --- SSH targets --------------------------------------------------------------------------------

def test_targets_after_the_hosts(targets):
    t = targets("box", "nas")
    t.add("by-hand", ticked=False)
    seen = []
    t.answer = {}
    plain = t.push

    def push(target, *args):
        seen.append(len(on(t.site, 26)))
        return plain(target, *args)
    t.site.c.app.state.pk.push = push
    i = go(t.site)
    r, o = roll(t.site, i), t.site.get(i)
    assert r.status == "done" and t.sent == ["box", "nas"] and seen == [2, 2]           # after the switch
    with t.site.engine.connect() as conn:
        push = sshdeliver.get(conn, r.push_id)
    assert (push.actor, push.cert_action_id, push.tally("green")) == ("", o.cert_action_id, 2)
    assert o.key_until - t.site.at > timedelta(days=6) and t.site.keys()                # to push once more
    assert t.site.settle(i).key_gone and t.site.keys() == []


def test_target_that_was_off_gets_it_later(targets):
    t = targets("box", "nas")
    t.answer["nas"] = sshpush.Outcome(sshpush.YELLOW, "unreachable")
    i = go(t.site)
    r = roll(t.site, i)
    assert (r.status, r.error, r.params) == ("running", "targets", {"n": 1}) and on(t.site, 26) == LEFT
    t.answer.clear()
    r = again(t.site, i)
    assert r.status == "done" and t.sent == ["box", "nas", "nas"] and len(all_runs(t.site)) == 1


def test_target_that_never_answers_ends_with_the_key(targets):
    t = targets("nas")
    t.answer["nas"] = sshpush.Outcome(sshpush.RED, "refused", "no", 1)
    i = go(t.site)
    for _ in range(30):
        if not again(t.site, i).running:
            break
    r = roll(t.site, i)
    assert (r.status, r.error) == ("failed", "key_gone") and len(t.sent) < 15
    t.site.settle(i)
    assert t.site.keys() == []


def test_unusable_ssh_key(targets):
    t = targets("box")
    t.key.write_bytes(b"nonsense")
    i = go(t.site)
    r = roll(t.site, i)
    assert (r.status, r.error) == ("running", "ssh_key") and on(t.site, 26) == LEFT
    assert t.site.get(i).key_until > t.site.at + timedelta(days=6)                      # it can still go there
    t.key.write_bytes(t.asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    assert again(t.site, i).status == "done" and t.sent == ["box"]


def test_no_target_before_a_host_serves_it(targets):
    t = targets("box")
    t.site.kw["probe"].error = "timeout"
    i = go(t.site)
    assert roll(t.site, i).error == "run" and t.sent == []
    t.site.kw["probe"].error = None
    assert again(t.site, i).status == "done" and t.sent == ["box"]


def test_key_deleted_by_hand_during_the_switch(targets):
    """The click on "delete the key" counts at once, not after the push."""
    t = targets("box")
    site = t.site
    main_ends_in(site, 15)
    i = automatic(site).id

    def on_put(hid, body):
        o = site.get(i)
        if o.key_until > site.at:
            site.post(f"/orders/{i}/end", page=f"/orders/{i}", what="forget")
    site.npm.on_put = on_put
    site.drive(i, "uploaded")
    r = roll(site, i)
    assert (r.status, r.error, t.sent) == ("failed", "key_gone", []) and on(site, 26) == LEFT


def test_no_target_while_somebody_else_switches(targets):
    """The lock may be held by the undo of this very switch."""
    t = targets("nas")
    t.answer["nas"] = sshpush.Outcome(sshpush.YELLOW, "unreachable")
    site = t.site
    i = go(site)
    t.answer.clear()
    holder = runs.acquire(site.engine)
    assert again(site, i).error == "busy" and t.sent == ["nas"]
    runs.release(site.engine, holder)
    assert again(site, i).status == "done" and t.sent == ["nas", "nas"]


def test_undone_just_before_the_push(targets, monkeypatch):
    t = targets("box")
    site, real = t.site, sshpush.load_client_key

    def load(path):
        if done := all_runs(site):
            site.post(f"/runs/{done[0].id}/undo", page=f"/runs/{done[0].id}")
        return real(path)
    monkeypatch.setattr(sshpush, "load_client_key", load)
    i = go(site)
    r = roll(site, i)
    assert (r.status, r.error, t.sent) == ("stopped", "undone", []) and on(site, 26) == GOOD | LEFT


def test_stop_just_before_the_push(targets, monkeypatch):
    """The push is in the log already, but nothing has gone out: it is closed, not carried out."""
    t = targets("box")
    site, real = t.site, sshdeliver.start

    def start(engine, **kw):
        push_id = real(engine, **kw)
        rollout.end(engine, roll(site, i), site.at, rollout.STOPPED, "by_hand")
        return push_id
    main_ends_in(site, 15)
    i = automatic(site).id
    monkeypatch.setattr(sshdeliver, "start", start)
    site.drive(i, "uploaded")
    with site.engine.connect() as conn:
        (push,) = sshdeliver.recent(conn)
    assert roll(site, i).status == "stopped" and t.sent == [] and push.finished_at is not None


def test_key_stays_for_targets_that_are_not_ticked(targets):
    """A person may still want to send it there."""
    t = targets()
    t.add("by-hand", ticked=False)
    i = go(t.site)
    assert roll(t.site, i).status == "done" and t.sent == []
    assert t.site.get(i).key_until > t.site.at + timedelta(days=6) and t.site.keys()


def test_key_goes_if_nothing_can_be_pushed(site):
    """A target nobody ticked and no SSH key: what would the certificate's key be kept for?"""
    line = "ssh-ed25519 " + "A" * 68
    box = sshtargets.Checked(name="box", host="192.0.2.20", port=22, username="deploy")
    sshtargets.add(site.engine, box, line, False)
    o = site.get(go(site))
    assert o.status == "uploaded" and o.key_until - site.at < timedelta(hours=1)
    assert site.settle(o.id).key_gone and site.keys() == []


def test_hosts_without_a_probe_wait_for_the_probe(targets):
    """No probe ever succeeds: the disabled host, which cannot be probed, stays where it is, too."""
    t = targets("box")
    site = t.site
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 2, 5)]
    site.npm.hosts[-1]["enabled"] = False
    site.kw["probe"].error = "timeout"
    i = go(site)
    again(site, i, 3)
    assert on(site, 26) == {1, 2, 5} and t.sent == [] and len(all_runs(site)) == 4
    site.kw["probe"].error = None
    assert again(site, i).status == "done" and on(site, 26) == set() and t.sent == ["box"]


# --- what can go wrong --------------------------------------------------------------------------

def test_probe_fails_every_time(site):
    """The new certificate does not arrive at nginx: one host is tried, and put back."""
    site.kw["probe"].error = "timeout"
    i = go(site)
    r = roll(site, i)
    assert (r.status, r.error, r.tries) == ("running", "run", 1) and on(site, 26) == GOOD | LEFT
    waits = []
    for _ in range(4):
        before = site.at
        r = again(site, i)
        waits.append(r.next_at - before)
        assert on(site, 26) == GOOD | LEFT and len(on(site, site.get(i).npm_cert_id)) == 0
    assert waits[-1] >= timedelta(days=1) and len(all_runs(site)) == 5
    assert 'id="rollout-problem"' in site.c.get(f"/orders/{i}").text
    site.kw["probe"].error = None
    assert again(site, i).status == "done" and on(site, 26) == LEFT


def test_one_broken_host_does_not_hold_up_the_others(site):
    main_ends_in(site, 15)
    site.npm.on_put = lambda hid, body: site.npm.nginx_fail.update(
        {(2, body["certificate_id"]): "answer"} if body["certificate_id"] != 26 else {})
    i = site.drive(automatic(site).id, "uploaded").id
    new = site.get(i).npm_cert_id
    first = on(site, new)
    assert roll(site, i).error == "run" and 2 not in first and len(first) < 5
    r = again(site, i)
    assert on(site, new) == GOOD - {2} and r.error == "run" and r.tries == 1             # progress: soon again
    r = again(site, i, 2)
    assert on(site, new) == GOOD - {2} and r.tries == 3
    site.npm.on_put = None
    site.npm.nginx_fail.clear()
    assert again(site, i).status == "done" and on(site, new) == GOOD


def test_two_failed_hosts_take_turns(site):
    """Host 2 had a bad moment, host 1 is broken for good: 2 must not wait behind 1 for ever."""
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 2)]
    site.kw["probe"].error = "timeout"
    i = go(site)
    again(site, i)
    assert len(all_runs(site)) == 2 and on(site, 26) == {1, 2}
    site.kw["probe"].error = None
    site.npm.nginx_fail[(1, site.get(i).npm_cert_id)] = "answer"
    again(site, i, 2)
    assert on(site, 26) == {1}


def test_given_up_after_a_month(site):
    site.kw["probe"].error = "timeout"
    i = go(site)
    r = roll(site, i)
    site.at += timedelta(days=31)                             # the computer slept: not at the first look
    for _ in range(10):
        r = again(site, i)
        if not r.running:
            break
    assert (r.status, r.error) == ("failed", "run") and len(all_runs(site)) == 4
    assert "The roll-out of order" in site.c.get("/", headers={"accept-language": "en"}).text


def test_npm_is_away(site):
    """After the upload, before the switch: a minute later it goes on."""
    main_ends_in(site, 15)
    i = automatic(site).id
    real, roller = site.worker._roller._load, site.worker._roller
    away = Inventory(npm_configured=True, dns_configured=False)
    roller._load = lambda: away if site.get(i).status == "uploaded" else real()
    site.drive(i, "uploaded")
    r = roll(site, i)
    assert (r.status, r.error, all_runs(site)) == ("running", "npm", [])
    assert r.next_at - site.at <= timedelta(minutes=1)
    with site.engine.connect() as conn:
        assert runs.lock_busy(conn) is None
    roller._load = real
    assert again(site, i).status == "done" and len(site.npm.uploads) == 1


def test_npm_refuses_the_upload(site):
    site.npm.upload_fail = 500
    i = go(site)
    r = roll(site, i)
    assert (r.status, r.error, site.get(i).status) == ("running", "upload", "fetched") and all_runs(site) == []
    assert len(site.npm.deleted) == 1                                                    # nothing half done stays
    page = site.c.get(f"/orders/{i}", headers={"accept-language": "en"}).text
    assert "NPM did not take the certificate" in page and 'id="order-upload"' not in page
    overview = site.c.get("/", headers={"accept-language": "en"}).text
    assert "has a problem" in overview and "waits to be put into NPM" not in overview
    site.npm.upload_fail = None
    assert again(site, i).status == "done" and site.settle(i).key_gone and site.keys() == []


def test_chain_nobody_trusts(make):  # noqa: F811
    site = make(AUTO, trust=TrustStore((), 0, 0))
    i = go(site)
    r = roll(site, i)
    assert (r.status, r.error, site.get(i).status) == ("running", "check", "fetched") and site.npm.uploads == []
    assert r.params["problems"][0]["key"].startswith("chain_")
    assert "chain" in site.c.get(f"/orders/{i}", headers={"accept-language": "en"}).text


def test_another_switch_is_running(site):
    main_ends_in(site, 15)
    i = automatic(site).id
    holder = runs.acquire(site.engine)
    site.drive(i, "uploaded")
    r = roll(site, i)
    assert (r.error, all_runs(site)) == ("busy", []) and on(site, 26) == GOOD | LEFT
    runs.release(site.engine, holder)
    assert again(site, i).status == "done"


def test_certificate_deleted_in_npm(site):
    site.kw["probe"].error = "timeout"
    i = go(site)
    new = site.get(i).npm_cert_id
    site.npm.certs = [c for c in site.npm.certs if c["id"] != new]
    r = again(site, i)
    assert (r.status, r.error) == ("failed", "gone") and len(all_runs(site)) == 1


def test_another_certificate_under_the_same_id(site):
    site.kw["probe"].error = "timeout"
    i = go(site)
    new = site.get(i).npm_cert_id
    site.npm.find_cert(new)["meta"]["certificate"] = pem(leaf(days_left=200))
    site.kw["probe"].error = None
    r = again(site, i)
    assert (r.status, r.error) == ("failed", "gone") and on(site, new) == set()


def test_unexpected_error_is_tried_again(site, monkeypatch):
    real = rollout.switch.build
    monkeypatch.setattr(rollout.switch, "build", lambda *a, **kw: 1 / 0)
    i = go(site)
    assert roll(site, i).error == "internal"
    with site.engine.connect() as conn:
        assert runs.lock_busy(conn) is None                                             # the lock is free again
    monkeypatch.setattr(rollout.switch, "build", real)
    assert again(site, i).status == "done"


class Died(BaseException):
    pass


def killed_at(site, dies) -> int:
    """An order whose process is killed at the first request to NPM for which `dies(request)` is true
    (it may carry the request out first). With SQLite the file is put back as it was at that moment:
    a killed process releases no lock and tidies nothing up. Then a new process runs to the end."""
    main_ends_in(site, 15)
    return killed(site, automatic(site).id, dies)


def killed(site, i: int, dies) -> int:
    while site.get(i).status != "issuing":
        site.tick(i)
    real, dead, armed, saved = site.npm.transport().handle_request, [], [False], []

    def handle(request):
        if armed[0] and (dead or dies(request, real)):
            if site.engine.dialect.name == "sqlite" and not saved:
                saved.append(sqlite3.connect(":memory:"))
                with closing(sqlite3.connect(site.engine.url.database)) as db:
                    db.backup(saved[0])
            dead.append(1)
            raise Died
        return real(request)
    site.kw["npm_transport"] = httpx.MockTransport(handle)
    site.restart()
    armed[0] = True
    with pytest.raises(Died):
        site.drive(i, "failed")
    armed[0] = False
    if saved:
        with closing(sqlite3.connect(site.engine.url.database)) as db:
            saved[0].backup(db)
    with site.engine.begin() as conn:                         # its locks go stale after three minutes
        conn.execute(run_lock.update().values(holder=None))
    site.restart()
    for _ in range(12):
        automatic(site)
        if (r := roll(site, i)) is not None and not r.running:
            break
        site.at += timedelta(minutes=10)
    return i


@pytest.mark.parametrize("after", [False, True])
@pytest.mark.parametrize("n", range(1, 23))
def test_process_ends_at_any_call_to_npm(targets, n, after):
    """Before the n-th call, or after it arrived and before its answer was read. The next process
    finishes: every host once on the new certificate, one certificate in NPM, the target served."""
    t = targets("box")
    site, count = t.site, [0]

    def dies(request, real):
        count[0] += 1
        if count[0] == n and after:
            real(request)
        return count[0] == n
    i = killed_at(site, dies)
    o, r = site.get(i), roll(site, i)
    assert r.status == "done" and on(site, o.npm_cert_id) == GOOD and on(site, 26) == LEFT and t.sent == ["box"]
    new = [c for c in site.npm.certs if c["id"] >= 100 and c["meta"].get("certificate")]
    assert [c["id"] for c in new] == [o.npm_cert_id]


def test_host_left_with_an_nginx_error_is_put_back(site):
    """Killed after a PUT that broke nginx for the host: nobody was there to put it back."""
    def dies(request, real):
        if request.method == "PUT" and request.url.path.endswith("/proxy-hosts/3"):
            site.npm.nginx_fail[(3, 100)] = "answer"
            real(request)
            return True
        return False
    i = killed_at(site, dies)
    host = next(h for h in site.npm.hosts if h["id"] == 3)
    assert host["certificate_id"] == 26 and host["meta"]["nginx_online"] is True
    if site.engine.dialect.name == "sqlite":                  # see killed_at
        assert [r.status for r in all_runs(site)][:2] == ["aborted", "error"]
    assert on(site, 100) == GOOD - {3} and (roll(site, i).status, roll(site, i).error) == ("running", "run")
    site.npm.nginx_fail.clear()
    assert again(site, i).status == "done" and on(site, 100) == GOOD


def test_probe_is_made_up_for(targets):
    """Killed between the PUT of the probe host and its probe, and no other host can be probed: it is
    switched once more, with the probe, before the other host and the SSH target get their turn."""
    t = targets("box")
    site = t.site
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    site.npm.hosts[-1]["enabled"] = False
    calls = site.kw["probe"].calls

    def dies(request, real):
        if request.method == "PUT" and request.url.path.endswith("/proxy-hosts/1"):
            real(request)
            site.kw["probe"].error = "timeout"
            return True
        return False
    i = killed_at(site, dies)
    assert calls and roll(site, i).error == "run" and on(site, 26) == {1, 5} and t.sent == []
    site.kw["probe"].error = None
    assert again(site, i).status == "done" and on(site, 26) == set() and t.sent == ["box"]


def test_run_that_ended_without_a_word_is_closed(site, monkeypatch):
    """Killed after the last host: there is nothing left to switch, and no run "in progress"."""
    monkeypatch.setattr(runs, "finish", lambda *args, **kw: True)
    i = go(site)
    (run,) = all_runs(site)
    assert run.status == "running"
    with site.engine.begin() as conn:
        conn.execute(acme_rollout.update().values(status="running", next_at=site.at.replace(tzinfo=None)))
    site.worker.tick()
    assert roll(site, i).status == "done" and [r.status for r in all_runs(site)] == ["aborted"]


@pytest.mark.parametrize("stuck, hosts", [(2, GOOD | LEFT), (1, GOOD | LEFT), (2, {1, 2, 5})])
def test_host_that_cannot_be_put_back_does_not_hold_up_the_others(site, stuck, hosts):
    """Neither when it was the probe host, nor when only a disabled host is left after the probe."""
    main_ends_in(site, 15)
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in hosts]
    if 7 not in hosts:
        site.npm.hosts[-1]["enabled"] = False

    def on_put(hid, body):
        if hid == stuck and body["certificate_id"] == 26:
            site.npm.put_fail[stuck] = (500, False)
        elif hid == stuck:
            site.npm.put_fail.pop(stuck, None)
            site.npm.nginx_fail[(stuck, body["certificate_id"])] = "answer"
    site.npm.on_put = on_put
    i = site.drive(automatic(site).id, "uploaded").id
    new = site.get(i).npm_cert_id
    assert roll(site, i).error == "run" and stuck in on(site, new) and on(site, 26) > hosts & LEFT
    r = again(site, i)
    assert (r.status, r.error, r.params) == ("running", "offline", {"n": 1}) and on(site, new) == hosts & GOOD
    assert again(site, i).error == "offline"
    site.npm.on_put = None
    site.npm.put_fail.clear()
    site.npm.nginx_fail.clear()
    assert again(site, i).status == "done" and on(site, new) == hosts & GOOD


@pytest.mark.parametrize("deleted", [False, True])
def test_stuck_probe_host_holds_up_what_cannot_be_probed(targets, deleted):
    """The probe failed and so did putting back: nobody has seen NPM serve the new certificate, so
    neither the disabled host nor the SSH target gets it. The same if the old one was deleted then."""
    t = targets("box")
    site = t.site
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    site.npm.hosts[-1]["enabled"] = False
    site.kw["probe"].error = "timeout"
    site.npm.on_put = lambda hid, body: site.npm.put_fail.update(
        {1: (500, False)} if body["certificate_id"] == 26 else {})
    i = go(site)
    new = site.get(i).npm_cert_id
    if deleted:
        site.npm.hosts.pop()
        site.npm.certs = [c for c in site.npm.certs if c["id"] != 26]
    for _ in range(2):
        r = again(site, i)
        assert (r.status, r.error, r.params) == ("running", "offline", {"n": 1})
        assert on(site, new) == {1} and t.sent == [] and len(all_runs(site)) == 1
    if deleted:
        return
    site.npm.on_put = None
    site.npm.put_fail.clear()
    site.kw["probe"].error = None
    assert again(site, i).status == "done" and on(site, new) == {1, 5} and t.sent == ["box"]


@pytest.mark.parametrize("probe", ["", "off"])
def test_probe_host_back_with_an_nginx_error(targets, probe):
    """The probe failed, and back on the old certificate nginx reports an error: that host is not
    tried again, and the disabled one and the SSH target wait for a probe - if there is one."""
    t = targets("box")
    site = t.site
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    site.npm.hosts[-1]["enabled"] = False
    site.kw["probe"].error = "timeout"
    site.npm.on_put = lambda hid, body: site.npm.nginx_fail.update(
        {(1, 26): "answer"} if body["certificate_id"] == 26 else {})
    i = go(site)
    if probe:
        site.settings = replace(site.settings, npm_tls_probe="off")
        site.restart()
        assert site.settings.probe_target is None
        assert again(site, i).status == "done" and on(site, 26) == {1} and t.sent == ["box"]
        return
    for _ in range(2):
        r = again(site, i)
        assert (r.status, r.error, r.params) == ("running", "no_probe", {"n": 1})
        assert on(site, 26) == {1, 5} and t.sent == [] and len(all_runs(site)) == 1
    site.npm.on_put = None
    site.npm.nginx_fail.clear()
    site.npm.hosts[0]["meta"]["nginx_online"] = True          # repaired
    site.kw["probe"].error = None
    assert again(site, i).status == "done" and on(site, 26) == set() and t.sent == ["box"]


def test_no_probe_at_all(site):
    """Only disabled hosts from the start: nothing has failed, so they are switched like by a click."""
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    for h in site.npm.hosts:
        h["enabled"] = False
    i = go(site)
    assert roll(site, i).status == "done" and on(site, 26) == set()


def test_error_without_any_host_to_probe(site):
    """One bad moment of NPM: no probe has failed, so the next try goes on without one, too."""
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    for h in site.npm.hosts:
        h["enabled"] = False
    site.npm.put_fail.update({1: (500, False), 5: (500, False)})
    i = go(site)
    assert roll(site, i).error == "run" and on(site, 26) == {1, 5}
    site.npm.put_fail.clear()
    assert again(site, i).status == "done" and on(site, 26) == set()


def test_probe_host_out_before_its_probe(targets):
    """nginx refused the new certificate for it, and the old one afterwards: no probe was ever made."""
    t = targets("box")
    site = t.site
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    site.npm.hosts[-1]["enabled"] = False
    site.npm.nginx_fail.update({(1, 26): "answer", (1, 100): "answer"})
    i = go(site)
    assert site.get(i).npm_cert_id == 100 and site.kw["probe"].calls == []
    assert again(site, i).error == "no_probe" and on(site, 26) == {1, 5} and t.sent == []


@pytest.mark.parametrize("more", [False, True])
def test_probe_host_disabled_after_its_probe_failed(targets, more):
    """Also if the same host failed once more since, for another reason."""
    t = targets("box")
    site = t.site
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    site.npm.hosts[-1]["enabled"] = False
    site.kw["probe"].error = "timeout"
    i = go(site)
    if more:
        site.npm.put_fail[1] = (500, False)
        again(site, i)
        site.npm.put_fail.clear()
    site.npm.hosts[0]["enabled"] = False
    assert again(site, i).error == "no_probe" and on(site, 26) == {1, 5} and t.sent == []


def test_host_a_process_ended_at_comes_last(site):
    def dies(request, real):
        return request.method == "PUT" and request.url.path.endswith("/proxy-hosts/3")
    i = killed_at(site, dies)
    assert roll(site, i).status == "done"
    with site.engine.connect() as conn:
        last = [h.npm_host_id for h in runs.hosts_of(conn, all_runs(site)[-1].id)]
    assert len(last) > 1 and last[-1] == 3


@pytest.mark.parametrize("cert_from, status", [(26, runs.OK), (27, runs.ERROR)])
def test_nginx_error_that_is_not_ours_is_left_alone(targets, cert_from, status):
    """The host went through and broke later, or somebody else moved it there from another certificate."""
    t = targets("nas")
    t.answer["nas"] = sshpush.Outcome(sshpush.YELLOW, "unreachable")
    site = t.site
    i = go(site)
    new, host = site.get(i).npm_cert_id, next(h for h in site.npm.hosts if h["id"] == 10)
    holder = runs.acquire(site.engine)
    run_id = runs.start(site.engine, kind=runs.SWITCH, cert_from=cert_from, cert_to=new, cert_from_name="a",
                        cert_to_name="b", actor="admin", hosts_planned=1)
    row = runs.host_pending(site.engine, run_id, 10, ("x.example.org",), cert_from, new)
    runs.host_result(site.engine, row, status, nginx_online=False, duration_ms=1)
    runs.finish(site.engine, run_id, status, done=0)
    runs.release(site.engine, holder)
    host["certificate_id"], host["meta"]["nginx_online"] = new, False
    assert again(site, i).error == "targets" and host["certificate_id"] == new


def test_lock_of_the_job_is_renewed_before_every_target(targets, monkeypatch):
    t, calls = targets("a", "b", "c"), []
    real = t.site.worker._roller._alive
    t.site.worker._roller._alive = lambda: (calls.append(len(t.sent)), real())
    go(t.site)
    assert t.sent == ["a", "b", "c"] and calls[-3:] == [0, 1, 2]


def test_lock_of_the_job_is_renewed_during_the_switch(site, monkeypatch):
    names = []
    real = runs.heartbeat
    monkeypatch.setattr(runs, "heartbeat", lambda engine, holder, run_id=None, *, name=runs.LOCK_NAME: (
        names.append(name), real(engine, holder, run_id, name=name))[1])
    go(site)
    at = [k for k, name in enumerate(names) if name == runs.LOCK_NAME]
    assert len(at) > 6 and all(names[k - 1] == worker.LOCK for k in at[1:])


# --- people have the last word ------------------------------------------------------------------

def test_undo_is_not_overruled(targets):
    t = targets("nas")
    t.answer["nas"] = sshpush.Outcome(sshpush.YELLOW, "unreachable")
    site = t.site
    i = go(site)
    (run,) = all_runs(site)
    assert roll(site, i).running
    site.post(f"/runs/{run.id}/undo", page=f"/runs/{run.id}")
    assert on(site, 26) == GOOD | LEFT
    r = again(site, i)
    assert (r.status, r.error) == ("stopped", "undone") and on(site, 26) == GOOD | LEFT and len(t.sent) == 1
    site.at += timedelta(days=2)
    automatic(site)
    assert len(all_runs(site)) == 2 and on(site, 26) == GOOD | LEFT


def test_undo_after_the_end(site):
    i = go(site)
    (run,) = all_runs(site)
    site.post(f"/runs/{run.id}/undo", page=f"/runs/{run.id}")
    for _ in range(3):
        site.at += timedelta(days=1)
        automatic(site)
    assert roll(site, i).status == "done" and on(site, 26) == GOOD | LEFT and len(all_runs(site)) == 2


def test_stop_and_try_now(site):
    site.kw["probe"].error = "timeout"
    i = go(site)
    page = f"/orders/{i}"
    before = roll(site, i)
    assert before.next_at > site.at
    site.post(f"/orders/{i}/rollout", page=page, step="retry")
    assert roll(site, i).next_at == site.at
    site.worker.tick()
    assert len(all_runs(site)) == 2
    site.post(f"/orders/{i}/rollout", page=page, step="stop")
    r = roll(site, i)
    assert (r.status, r.error, r.next_at) == ("stopped", "by_hand", None)
    site.kw["probe"].error = None
    site.at += timedelta(days=2)
    automatic(site)
    assert len(all_runs(site)) == 2 and on(site, 26) == GOOD | LEFT
    assert 'id="rollout-form"' not in site.c.get(page).text


def test_stopped_before_the_upload_can_go_on_by_hand(site):
    site.npm.upload_fail = 500
    i = go(site)
    site.post(f"/orders/{i}/rollout", page=f"/orders/{i}", step="stop")
    site.npm.upload_fail = None
    site.at += timedelta(days=2)
    automatic(site)
    assert site.get(i).status == "fetched"
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}", name="mine")
    assert site.get(i).status == "uploaded"


def test_stop_during_the_switch(targets):
    """The click comes while the hosts are switched: the run is finished, then nothing more. The key
    does not go to the SSH targets."""
    t = targets("box")
    site = t.site
    main_ends_in(site, 15)
    i = automatic(site).id

    def on_put(hid, body):
        r = roll(site, i)
        if r.running:
            rollout.end(site.engine, r, site.at, rollout.STOPPED, "by_hand")
    site.npm.on_put = on_put
    site.drive(i, "uploaded")
    assert roll(site, i).status == "stopped" and on(site, 26) == LEFT and all_runs(site)[0].status == "ok"
    with site.engine.connect() as conn:
        assert t.sent == [] and sshdeliver.recent(conn) == []


def test_stop_before_the_upload(site):
    main_ends_in(site, 15)
    i, real = automatic(site).id, site.worker._roller._load

    def load():
        if (r := roll(site, i)) and r.running:
            rollout.end(site.engine, r, site.at, rollout.STOPPED, "by_hand")
        return real()
    site.worker._roller._load = load
    site.drive(i, "fetched")
    site.worker.tick()
    assert roll(site, i).status == "stopped" and site.get(i).status == "fetched" and site.npm.uploads == []


def test_stop_while_npm_is_read(site):
    """No run is under way yet, so there is none to finish."""
    main_ends_in(site, 15)
    i, real = automatic(site).id, site.worker._roller._load

    def load():
        if (r := roll(site, i)) and r.running and r.cert_to is not None:
            rollout.end(site.engine, r, site.at, rollout.STOPPED, "by_hand")
        return real()
    site.worker._roller._load = load
    site.drive(i, "uploaded")
    assert roll(site, i).status == "stopped" and all_runs(site) == [] and on(site, 26) == GOOD | LEFT
    with site.engine.connect() as conn:
        assert runs.lock_busy(conn) is None


def test_stop_just_before_the_switch(site, monkeypatch):
    """The run is in the log already: it is carried out, not left there without an end."""
    real = runs.start

    def start(engine, **kw):
        run_id = real(engine, **kw)
        rollout.end(engine, roll(site, i), site.at, rollout.STOPPED, "by_hand")
        return run_id
    main_ends_in(site, 15)
    i = automatic(site).id
    monkeypatch.setattr(runs, "start", start)
    site.drive(i, "uploaded")
    assert roll(site, i).status == "stopped" and [r.status for r in all_runs(site)] == ["ok"]


def test_stopped_one_is_not_followed_by_an_older_one(site):
    main_ends_in(site, 40)
    site.ca.days = 100
    old = site.start()
    site.drive(old, "fetched")
    new = site.start()
    site.drive(new, "fetched")
    assert 'id="order-rolls"' in site.c.get(f"/orders/{new}").text
    assert 'id="order-rolls"' not in site.c.get(f"/orders/{old}").text
    site.npm.upload_fail = 500
    main_ends_in(site, 15)
    automatic(site)
    site.post(f"/orders/{new}/rollout", page=f"/orders/{new}", step="stop")
    site.npm.upload_fail = None
    site.at += timedelta(days=1)
    automatic(site)
    assert roll(site, old) is None and site.get(old).status == "fetched" and all_runs(site) == []


def test_discarded_while_it_waits(site):
    site.npm.upload_fail = 500
    i = go(site)
    site.end(i)
    r = roll(site, i)
    assert site.get(i).status == "discarded" and (r.status, r.error, r.next_at) == ("stopped", "discarded", None)


def test_discarded_without_a_word_to_the_roll_out(site):
    site.npm.upload_fail = 500
    i = go(site)
    orders.end(site.engine, site.get(i), site.at, orders.DISCARDED)
    r = again(site, i)
    assert (r.status, r.error) == ("stopped", "discarded")


def test_setting_taken_back(site):
    site.kw["probe"].error = "timeout"
    i = go(site)
    site.settings = replace(site.settings, acme_rollout=False)
    site.restart()
    r = again(site, i)
    assert (r.status, r.error) == ("stopped", "off") and len(all_runs(site)) == 1


def test_rest_done_by_hand(site):
    """Somebody has switched what was left: nothing to do, and no run without hosts."""
    site.kw["probe"].error = "timeout"
    i = go(site)
    new = site.get(i).npm_cert_id
    for h in site.npm.hosts:
        if h["id"] in GOOD:
            h["certificate_id"] = new
    r = again(site, i)
    assert r.status == "done" and len(all_runs(site)) == 1


@pytest.mark.parametrize("deleted", [False, True])
def test_hosts_moved_elsewhere_by_hand(targets, deleted):
    """No host serves the certificate, so the SSH targets do not get it either."""
    t = targets("box")
    site = t.site
    site.kw["probe"].error = "timeout"
    i = go(site)
    for h in site.npm.hosts:
        if h["certificate_id"] == 26:
            h["certificate_id"] = 28
    if deleted:
        site.npm.certs = [c for c in site.npm.certs if c["id"] != 26]
    site.kw["probe"].error = None
    r = again(site, i)
    assert (r.status, r.error, t.sent) == ("stopped", "elsewhere", []) and len(all_runs(site)) == 1


def test_no_host_can_take_it(site):
    main_ends_in(site, 15)
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in LEFT]
    i = go(site)
    r = roll(site, i)
    assert (r.status, r.error, r.params, all_runs(site)) == ("failed", "no_host", {"n": 2}, [])


# --- over several renewals ----------------------------------------------------------------------

def renew(site, days_later: float, life: float = 90) -> orders.Order | None:
    """So much later: the next automatic order with its roll-out, if one is due."""
    site.at += timedelta(days=days_later)
    site.ca.days = (site.at - datetime.now(UTC)).total_seconds() / 86400 + life
    with site.engine.connect() as conn:
        last = orders.recent(conn, 1)
    o = automatic(site)
    if o is None or [o.id] == [x.id for x in last]:
        return None
    return site.drive(o.id, "fetched", "uploading", "uploaded")


def stay_behind(site, *move: int) -> None:
    """Of the hosts on the old certificate only these can be switched."""
    for h in site.npm.hosts:
        if h["certificate_id"] == 26 and h["id"] not in move:
            h["domain_names"] = [f"h{h['id']}.example.net"]
            h["meta"] = {"nginx_online": True}


def test_most_hosts_stay_on_the_old_certificate(site):
    """They have names the order lacks. The next renewal must look at the certificate that was
    ordered last, not at the one with the most hosts."""
    main_ends_in(site, 15, names=("*.example.org", "example.org", "*.example.net"))
    stay_behind(site, 1, 2)
    first = renew(site, 0)
    assert roll(site, first.id).status == "done" and on(site, first.npm_cert_id) == {1, 2}
    assert renew(site, 30) is None and renew(site, 39) is None           # the old one has expired, this one not
    second = renew(site, 2)
    r = roll(site, second.id)
    assert (r.status, r.error, r.cert_from) == ("done", None, first.npm_cert_id)
    assert on(site, second.npm_cert_id) == {1, 2} and len(on(site, 26)) > 2


def test_host_left_behind_comes_along_with_the_next_one(site):
    """An nginx error at the first renewal, mended since: no certificate of ours runs out with a
    host on it that could have a newer one."""
    first = go(site)
    old, one = site.get(first), site.npm.find(7)
    assert on(site, 26) == LEFT
    one["meta"] = {"nginx_online": True}
    second = renew(site, 75)
    r = roll(site, second.id)
    assert (r.status, r.params) == ("done", {"left": 1})
    assert on(site, second.npm_cert_id) == GOOD | {7} and on(site, old.npm_cert_id) == set() and on(site, 26) == {8}
    assert [(x.cert_from, x.hosts_done) for x in all_runs(site)] == [(26, 6), (old.npm_cert_id, 6), (26, 1)]


def test_failing_host_does_not_hold_up_those_on_another_certificate(site):
    """The first certificate has a host NPM cannot switch, at every look; the other ones get the new
    certificate all the same, and the page shows both runs and how many are left."""
    first = go(site)
    site.npm.find(7)["meta"] = {"nginx_online": True}
    site.npm.put_fail = {1: (500, False)}
    second = renew(site, 75)
    r = roll(site, second.id)
    assert (r.status, r.error, r.cert_from) == ("running", "run", site.get(first).npm_cert_id)
    assert 7 in on(site, second.npm_cert_id)
    site.npm.put_fail = {}
    r = again(site, second.id)
    assert (r.status, r.params) == ("done", {"left": 1}) and on(site, second.npm_cert_id) == GOOD | {7}
    html = site.c.get(f"/orders/{second.id}").text
    assert [f"/runs/{x.id}" in html for x in all_runs(site)] == [False, True, True, True]


@pytest.mark.parametrize("probe", [True, False])
def test_others_wait_if_the_first_ones_failed(targets, probe):
    """The new certificate is not served, or NPM does not take it for the host to probe: a host on
    another certificate that cannot be probed must not get it either."""
    site = targets().site
    first = go(site)
    one = site.npm.find(7)
    one["meta"], one["domain_names"] = {"nginx_online": True}, ["*.example.org"]
    if probe:
        site.kw["probe"].error = "timeout"
    else:
        site.npm.put_fail = {h: (500, False) for h in GOOD}
    second = renew(site, 75)
    r = again(site, second.id)
    assert (r.status, r.error) == ("running", "run") and on(site, second.npm_cert_id) == set()
    assert 7 in on(site, 26) and on(site, site.get(first).npm_cert_id) == GOOD
    site.kw["probe"].error, site.npm.put_fail = None, {}
    assert again(site, second.id).status == "done" and on(site, second.npm_cert_id) == GOOD | {7}


@pytest.mark.parametrize("after", [False, True])
@pytest.mark.parametrize("n", range(8, 27, 3))
def test_process_ends_during_a_renewal_with_hosts_left_behind(site, n, after):
    first, count = go(site), [0]
    site.npm.find(7)["meta"] = {"nginx_online": True}

    def dies(request, real):
        count[0] += 1
        if count[0] == n and after:
            real(request)
        return count[0] == n
    site.at += timedelta(days=75)
    site.ca.days = (site.at - datetime.now(UTC)).total_seconds() / 86400 + 90
    i = killed(site, automatic(site).id, dies)
    r = roll(site, i)
    assert (r.status, r.params) == ("done", {"left": 1})
    assert on(site, site.get(i).npm_cert_id) == GOOD | {7} and on(site, site.get(first).npm_cert_id) == set()
    with site.engine.connect() as conn:                       # every host by a run that was finished
        last = {h.npm_host_id: h.status for x in all_runs(site)[1:] for h in runs.hosts_of(conn, x.id)}
    assert last == dict.fromkeys(GOOD | {7}, "ok")


def test_process_ends_at_a_host_from_another_certificate(site):
    """NPM has taken the change, and nobody has probed or noted it: back, and a run of its own."""
    go(site)
    site.npm.find(7)["meta"] = {"nginx_online": True}

    def dies(request, real):
        if request.method == "PUT" and request.url.path.endswith("/proxy-hosts/7"):
            real(request)
            return True
    site.at += timedelta(days=75)
    site.ca.days = (site.at - datetime.now(UTC)).total_seconds() / 86400 + 90
    i = killed(site, automatic(site).id, dies)
    assert roll(site, i).status == "done" and on(site, site.get(i).npm_cert_id) == GOOD | {7}
    assert [x.hosts_done for x in all_runs(site)[1:]] == [6, 0, 1]
    if site.engine.dialect.name == "sqlite":                  # see killed_at
        assert [x.status for x in all_runs(site)[1:]] == ["ok", "aborted", "ok"]


def stick(site) -> None:
    """Host 7 gets an nginx error with every new certificate, and NPM refuses to put it back."""
    def on_put(hid, body):
        if hid == 7 and body["certificate_id"] == 26:
            site.npm.put_fail[7] = (500, False)
        elif hid == 7:
            site.npm.put_fail.pop(7, None)
            site.npm.nginx_fail[(7, body["certificate_id"])] = "answer"
    site.npm.on_put = on_put


def mend(site) -> None:
    site.npm.on_put = None
    site.npm.put_fail.clear()
    site.npm.nginx_fail.clear()


@pytest.mark.parametrize("deleted", [False, True])
def test_host_from_another_certificate_that_cannot_be_put_back_is_reported(site, deleted):
    """It stands on the new certificate with an nginx error: no "done" over a host that is down."""
    go(site)
    site.npm.find(7)["meta"] = {"nginx_online": True}

    stick(site)
    i = renew(site, 75).id
    new = site.get(i).npm_cert_id
    assert roll(site, i).error == "run" and on(site, new) == GOOD | {7}
    r = again(site, i)
    assert (r.status, r.error, r.params) == ("running", "offline", {"n": 1})
    mend(site)
    if deleted:                                               # nothing to go back to: a person mends the host
        site.npm.certs = [c for c in site.npm.certs if c["id"] != 26]
        assert again(site, i).error == "offline"
        site.npm.find(7)["meta"] = {"nginx_online": True}
    assert again(site, i).status == "done" and on(site, new) == GOOD | {7}
    assert len(all_runs(site)) == (3 if deleted else 4)


def test_host_put_back_with_an_nginx_error_counts_as_left(site):
    go(site)
    site.npm.find(7)["meta"] = {"nginx_online": True}
    stick(site)
    i = renew(site, 75).id
    assert roll(site, i).error == "run"
    mend(site)
    site.npm.nginx_fail[(7, 26)] = "answer"
    r = again(site, i)
    assert (r.status, r.params) == ("done", {"left": 2}) and on(site, 26) == LEFT


def test_hosts_of_the_first_certificate_still_wait(site):
    """Nothing to switch on the other certificate and no host on the new one yet: no end for that."""
    old = site.get(go(site)).npm_cert_id
    site.npm.find(7)["meta"] = {"nginx_online": True}
    stick(site)
    site.npm.put_fail = {h: (500, False) for h in GOOD}
    i = renew(site, 75).id
    new = site.get(i).npm_cert_id
    assert roll(site, i).error == "run" and on(site, new) == {7}
    site.npm.on_put = None
    del site.npm.put_fail[7]
    site.npm.nginx_fail = {(7, 26): "answer"}
    r = again(site, i)
    assert (r.status, r.error) == ("running", "run") and on(site, new) == set() and on(site, old) == GOOD
    mend(site)
    r = again(site, i)
    assert (r.status, r.params) == ("done", {"left": 2}) and on(site, new) == GOOD


def test_stuck_host_that_somebody_moved_is_not_put_back(site):
    """Its last switch to the new certificate counts, whichever certificate it came from."""
    old = site.get(go(site)).npm_cert_id
    one = site.npm.find(7)
    one["meta"] = {"nginx_online": True}
    stick(site)
    i = renew(site, 75).id
    new = site.get(i).npm_cert_id
    assert again(site, i).error == "offline"
    mend(site)
    one["certificate_id"], one["meta"] = old, {"nginx_online": True}
    before = len(site.npm.puts)
    assert again(site, i).status == "done"
    assert [(h, b["certificate_id"]) for h, b in site.npm.puts[before:]] == [(7, new)]


def test_probe_host_that_failed_from_two_certificates(targets):
    """The only host to probe fails, a person moves it to another certificate, and it fails from there
    too: the disabled host and the SSH target still wait for a probe."""
    t = targets("box")
    site = t.site
    site.npm.hosts = [h for h in site.npm.hosts if h["id"] in (1, 5)]
    site.npm.hosts[-1]["enabled"] = False
    old = site.get(go(site)).npm_cert_id
    t.sent.clear()
    site.npm.on_put = lambda hid, body: site.npm.nginx_fail.update(
        {(1, body["certificate_id"]): "answer"} if body["certificate_id"] not in (26, old) else {})
    i = renew(site, 75).id
    new = site.get(i).npm_cert_id
    assert roll(site, i).error == "run"
    site.npm.find(1).update(certificate_id=26, meta={"nginx_online": True})
    for _ in range(3):
        again(site, i)
        assert on(site, new) == set() and t.sent == []
    mend(site)
    site.npm.find(1)["meta"] = {"nginx_online": True}
    assert again(site, i, 2).status == "done" and on(site, new) == {1, 5} and t.sent == ["box"]


def test_host_on_a_certificate_of_its_own_is_left_alone(site):
    first = go(site)
    site.npm.find(1)["certificate_id"] = 28                          # somebody's choice, never rolled out
    second = renew(site, 75)
    assert roll(site, second.id).status == "done" and on(site, second.npm_cert_id) == GOOD - {1}
    assert site.npm.find(1)["certificate_id"] == 28 and on(site, site.get(first).npm_cert_id) == set()


def test_old_majority_is_back_when_the_new_one_ends(make):  # noqa: F811
    """Most hosts could not be switched at the time and can be now. The certificate with the few
    others counts as the successor of the old one, but it ends soon itself."""
    site = make(AUTO)
    main_ends_in(site, 15)
    broken = [h for h in site.npm.hosts if h["id"] in GOOD - {1, 2}]
    for h in broken:
        h["meta"] = {"nginx_online": False}
    first = renew(site, 0)
    assert on(site, first.npm_cert_id) == {1, 2}
    for h in broken:
        h["meta"] = {"nginx_online": True}
    second = renew(site, 75)
    assert roll(site, second.id).status == "done" and on(site, second.npm_cert_id) == GOOD
    assert on(site, first.npm_cert_id) == set()


def test_rolled_out_although_nothing_could_be_ordered(site):
    """It takes neither the DNS provider nor the account."""
    main_ends_in(site, 40)
    i = site.start()
    site.drive(i, "fetched")
    site.settings = replace(site.settings, acme_dns_provider="none", ionos_api_key=None)
    site.restart()
    main_ends_in(site, 10)
    site.worker._auto_at = None
    site.worker.tick()
    assert roll(site, i).status == "done" and on(site, site.get(i).npm_cert_id) == GOOD


# --- two containers, pages ----------------------------------------------------------------------

def test_only_the_container_with_the_key(site):
    site.kw["probe"].error = "timeout"
    go(site)
    site.worker._store_id = "other"
    site.at += timedelta(days=2)
    site.worker.tick()
    assert len(all_runs(site)) == 1
    assert "container" in site.c.get("/", headers={"accept-language": "en"}).text        # nobody takes care of it


def test_pages(site):
    english = {"accept-language": "en"}
    site.kw["probe"].error = "timeout"
    i = go(site)
    page = site.c.get(f"/orders/{i}", headers=english).text
    assert 'id="rollout-problem"' in page and "Next try" in page and "Try again now" in page
    assert "has a problem" in site.c.get("/", headers=english).text
    assert "by itself" in site.c.get("/runs", headers=english).text
    site.kw["probe"].error = None
    r = again(site, i)
    page = site.c.get(f"/orders/{i}", headers=english).text
    assert "2 proxy host(s) stay" in page and f'href="/runs/{r.run_id}"' in page
    assert "was rolled out by itself on" in site.c.get("/", headers=english).text
    assert "by itself" in site.c.get(f"/runs/{r.run_id}", headers=english).text
    site.at += timedelta(days=1)
    assert "as soon as a new certificate" in site.c.get("/orders", headers=english).text


def test_buttons_need_sign_in_and_token(site):
    site.kw["probe"].error = "timeout"
    i = go(site)
    assert site.c.post(f"/orders/{i}/rollout", data={"csrf_token": "x", "step": "stop"}).status_code == 403
    assert roll(site, i).running
    site.c.cookies.clear()
    assert site.c.post(f"/orders/{i}/rollout", data={"step": "stop"}).headers["location"] == "/login"
    assert roll(site, i).running


def test_one_rollout_per_order_and_one_at_a_time(site):
    at = site.at
    assert rollout.start(site.engine, 1, 26, at) and not rollout.start(site.engine, 1, 26, at)
    assert rollout.start(site.engine, 2, 26, at)
    assert roll(site, 1).status == "stopped" and roll(site, 1).error == "replaced" and roll(site, 2).running


def test_unreadable_folder_only_matters_when_something_is_due(site):
    (site.folder / "store").write_text("garbage")
    site.worker._store_id = None
    site.worker.tick()
