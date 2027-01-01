# SPDX-License-Identifier: GPL-3.0-or-later
"""Certificate switch without the web layer, against SQLite and MySQL: order of the hosts,
the run per host with its log, the TLS probe, the stop at the first error with the host
put back, NPM's trap (id saved before the nginx test), undo by the live state, the lock."""

import dataclasses
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update

from proxykeep import inventory, runs, switch
from proxykeep.db import migrate
from proxykeep.db.engine import utcnow
from proxykeep.db.tables import run_lock
from proxykeep.providers import READ_TIMEOUT
from proxykeep.providers.npm import NpmClient, ProxyHost

from certgen import chain_pem, leaf, pem
from fakes.npm import SECRET_IN_BODY, FakeNpm
from switchhelp import FakeProbe, served, trust

URL, USER, PW = "http://npm.example.org:81", "proxykeep@example.org", "npm-password-123"


def site():
    """Hosts 1-6 on certificate 10; 20 is the new one, 30 one that covers less."""
    f = FakeNpm()
    chain = chain_pem()
    f.cert(10, "old", pem(leaf(days_left=20)), chain)
    f.cert(20, "new", pem(leaf(days_left=200, days_valid=300)), chain)
    f.cert(30, "narrow", pem(leaf(("a.example.org",), days_left=300, days_valid=400)), chain,
           domains=("a.example.org",))
    f.host(1, ["b.example.org"], cert=10)
    f.host(2, ["a.example.org"], cert=10)
    f.host(3, ["c.example.org"], cert=10, enabled=False)
    f.host(4, ["keep.example.org"], cert=10)
    f.host(5, ["x.example.net"], cert=10)                    # not covered by *.example.org
    f.host(6, ["d.example.org"], cert=10, online=False)      # nginx error before
    f.host(7, ["other.example.org"], cert=30)
    return f


def load(f) -> inventory.Inventory:
    inv = inventory.Inventory(npm_configured=True, dns_configured=False)
    with NpmClient(URL, USER, PW, timeout=READ_TIMEOUT, transport=f.transport()) as npm:
        inv.hosts, inv.certs, inv.main_cert_id = inventory.build(npm.proxy_hosts(), npm.certificates())
    inv.npm_ok = True
    return inv


@pytest.fixture
def mdb(engine):
    """The test database (SQLite and MySQL), migrated."""
    migrate.migrate(engine)
    return engine


def runner(engine, f, probe=None, target=("npm.example.org", 443)):
    return switch.Runner(engine, lambda: NpmClient(URL, USER, PW, transport=f.transport()), probe, target,
                         sleep=lambda s: None)


def start(engine, f, ids=None, own=frozenset({"keep.example.org"}), probe="default", to=20):
    inv = load(f)
    plan = switch.build(inv, 10, to, set(own), trust())
    assert plan.ok, plan.problems
    chosen = [p for p in plan.hosts if (ids is None and p.preselected) or (ids is not None and p.id in ids)]
    ordered = switch.ordered_selection(chosen, plan.target, set(own))
    steps = switch.steps_for(ordered, 10, to)
    holder = runs.acquire(engine)
    run_id = runs.start(engine, kind=runs.SWITCH, cert_from=10, cert_to=to, cert_from_name="old",
                        cert_to_name="new", actor="admin", hosts_planned=len(steps))
    p = FakeProbe(f) if probe == "default" else probe
    status = runner(engine, f, p).execute(run_id, holder, steps, target_sha256=plan.target.info.sha256)
    return run_id, status, steps, p


def rows(engine, run_id):
    with engine.connect() as conn:
        return {r.npm_host_id: r for r in runs.hosts_of(conn, run_id)}


def the_run(engine, run_id):
    with engine.connect() as conn:
        return runs.get(conn, run_id)


def cert_of(f, hid):
    return f.find(hid)["certificate_id"]


# --- plan ----------------------------------------------------------------------------------------

def test_order_and_marks():
    plan = switch.build(load(site()), 10, 20, {"keep.example.org"}, trust())
    assert plan.ok
    got = [(p.id, p.marks, p.selectable, p.preselected) for p in plan.hosts]
    assert got == [
        (2, ("probe",), True, True),                        # first enabled covered host, by name
        (1, (), True, True),
        (6, ("nginx_error",), True, False),
        (5, ("uncovered",), False, False),
        (3, ("disabled",), True, True),
        (4, ("own",), True, True),                          # ProxyKeep's own name: last
    ]


def test_probe_host_is_picked_among_the_chosen():
    plan = switch.build(load(site()), 10, 20, set(), trust())
    chosen = [p for p in plan.hosts if p.id in (1, 3)]
    ordered = switch.ordered_selection(chosen, plan.target, set())
    assert [(p.id, p.probe) for p in ordered] == [(1, True), (3, False)]
    steps = switch.steps_for(ordered, 10, 20)
    assert steps[0].probe == "b.example.org" and steps[1].probe is None


def test_wildcard_only_host_cannot_be_probed():
    f = site()
    f.hosts = [h for h in f.hosts if h["id"] == 1]
    f.hosts[0]["domain_names"] = ["*.example.org"]
    plan = switch.build(load(f), 10, 20, set(), trust())
    assert [p.marks for p in plan.hosts] == [()]           # a wildcard name covers itself, but no SNI to send


def test_proposal_is_the_longest_valid_that_passes():
    inv = load(site())
    assert switch.proposal(inv, 10, trust()) == 30          # lives longest, chain ok (covers less: per host)
    assert switch.proposal(inv, 10, switch.TrustStore((), 0, 0)) is None


def test_problems_block_the_plan():
    inv = load(site())
    plan = switch.build(inv, 20, 10, set(), trust())
    assert [p.key for p in plan.problems] == ["shorter"] and not plan.ok
    assert [p.key for p in switch.build(inv, 10, 99, set(), trust()).problems] == ["no_target"]
    assert [p.key for p in switch.build(inv, 99, 20, set(), trust()).problems] == ["no_source"]


# --- the run -------------------------------------------------------------------------------------

def test_full_run(mdb):
    f = site()
    run_id, status, steps, probe = start(mdb, f)
    assert status == runs.OK
    assert [s.host_id for s in steps] == [2, 1, 3, 4]
    assert f.puts == [(2, {"certificate_id": 20}), (1, {"certificate_id": 20}), (3, {"certificate_id": 20}),
                      (4, {"certificate_id": 20})]                       # nothing but the certificate
    assert probe.calls == [("npm.example.org", 443, "a.example.org")]
    r = the_run(mdb, run_id)
    assert (r.status, r.hosts_done, r.hosts_planned, r.finished_at is not None) == ("ok", 4, 4, True)
    got = rows(mdb, run_id)
    assert {h: (x.status, x.nginx_online, x.cert_from, x.cert_to) for h, x in got.items()} == {
        2: ("ok", True, 10, 20), 1: ("ok", True, 10, 20), 3: ("ok", None, 10, 20), 4: ("ok", True, 10, 20)}
    assert got[2].domains == ("a.example.org",) and got[2].duration_ms is not None
    with mdb.connect() as conn:
        assert runs.lock_busy(conn) is None                              # released
    assert cert_of(f, 5) == 10 and cert_of(f, 6) == 10                   # not chosen


def test_nginx_error_stops_and_puts_the_host_back(mdb):
    f = site()
    f.nginx_fail[(1, 20)] = "answer"
    run_id, status, _, _ = start(mdb, f)
    assert status == runs.ERROR
    got = rows(mdb, run_id)
    assert set(got) == {2, 1}                                            # stopped at host 1
    assert got[1].status == "error" and got[1].message == "host.msg.nginx_error"
    assert got[1].params["revert"] == "ok" and got[1].nginx_online is False
    assert cert_of(f, 1) == 10 and cert_of(f, 2) == 20                   # host 2 stays switched
    assert f.puts[-1] == (1, {"certificate_id": 10})
    r = the_run(mdb, run_id)
    assert (r.status, r.message, r.params, r.hosts_done) == ("error", "run.msg.halted", {"host": "b.example.org"}, 1)


def test_nginx_error_as_http_500_is_read_back(mdb):
    f = site()
    f.nginx_fail[(1, 20)] = "error"
    run_id, status, _, _ = start(mdb, f)
    got = rows(mdb, run_id)
    assert status == runs.ERROR and got[1].message == "host.msg.nginx_error"
    assert got[1].params == {"kind": "http", "status": 500, "revert": "ok"}
    assert cert_of(f, 1) == 10


def test_error_answer_but_saved_counts_as_switched(mdb):
    """NPM saved the id and nginx is fine, but the answer was an error: read back → ok."""
    f = site()
    f.put_fail[1] = (500, True)
    run_id, status, _, _ = start(mdb, f)
    got = rows(mdb, run_id)
    assert status == runs.OK and got[1].status == "ok" and got[1].message == "host.msg.confirmed"


def test_refused_and_not_saved_needs_no_revert(mdb):
    f = site()
    f.put_fail[1] = (400, False)
    run_id, status, _, _ = start(mdb, f)
    got = rows(mdb, run_id)
    assert status == runs.ERROR and got[1].message == "host.msg.not_switched" and "revert" not in got[1].params
    assert f.puts[-1] == (1, {"certificate_id": 20})                     # no PUT back


def test_read_back_fails_state_unknown_put_back(mdb):
    f = site()
    f.put_fail[1] = (502, True)

    def on_put(hid, body):
        f.get_fail.add(hid)                              # reading back fails after the PUT
        if body == {"certificate_id": 10}:
            f.put_fail.pop(hid)
    f.on_put = on_put
    run_id, status, _, _ = start(mdb, f)
    got = rows(mdb, run_id)
    assert got[1].message == "host.msg.unknown" and got[1].params["revert"] == "ok" and cert_of(f, 1) == 10


def test_putting_back_fails_is_reported(mdb):
    f = site()
    f.put_fail[1] = (502, True)                          # every PUT fails, the host cannot be read back
    f.on_put = lambda hid, body: f.get_fail.add(hid)
    run_id, status, _, _ = start(mdb, f)
    got = rows(mdb, run_id)
    assert status == runs.ERROR and got[1].params == {"kind": "http", "status": 502, "read": "http",
                                                      "revert": "failed"}


def test_probe_sees_the_old_certificate(mdb):
    f = site()
    p = FakeProbe(f, lag=2, stale=served(f, "b.example.org"))           # nginx keeps serving the old one
    run_id, status, _, _ = start(mdb, f, probe=p)
    got = rows(mdb, run_id)
    assert status == runs.ERROR and list(got) == [2]
    assert got[2].message == "host.msg.probe_failed" and got[2].params == {
        "probe": "other_cert", "name": "a.example.org", "revert": "ok"}
    assert len(p.calls) == 2 and cert_of(f, 2) == 10 and f.puts == [(2, {"certificate_id": 20}),
                                                                      (2, {"certificate_id": 10})]


def test_probe_second_try_is_enough(mdb):
    f = site()
    p = FakeProbe(f, lag=1, stale="00")
    _, status, _, _ = start(mdb, f, probe=p)
    assert status == runs.OK and len(p.calls) == 2


def test_probe_unreachable(mdb):
    f = site()
    run_id, status, _, _ = start(mdb, f, probe=FakeProbe(f, error="unreachable"))
    assert status == runs.ERROR and rows(mdb, run_id)[2].params["probe"] == "unreachable"


def test_probe_switched_off(mdb):
    f = site()
    holder = runs.acquire(mdb)
    inv = load(f)
    plan = switch.build(inv, 10, 20, set(), trust())
    steps = switch.steps_for(switch.ordered_selection(plan.selectable, plan.target, set()), 10, 20)
    run_id = runs.start(mdb, kind=runs.SWITCH, cert_from=10, cert_to=20, cert_from_name="o", cert_to_name="n",
                        actor="admin", hosts_planned=len(steps))
    r = switch.Runner(mdb, lambda: NpmClient(URL, USER, PW, transport=f.transport()), None, None, sleep=lambda s: None)
    assert r.execute(run_id, holder, steps, target_sha256="x") == runs.OK
    assert the_run(mdb, run_id).message == "run.msg.no_probe"


def test_only_disabled_hosts_means_no_probe(mdb):
    _, status, _, p = start(mdb, site(), ids={3})
    assert status == runs.OK and p.calls == []


def test_unexpected_failure_ends_the_run_and_frees_the_lock(mdb):
    holder = runs.acquire(mdb)
    run_id = runs.start(mdb, kind=runs.SWITCH, cert_from=10, cert_to=20, cert_from_name="o", cert_to_name="n",
                        actor="admin", hosts_planned=1)

    def broken():
        raise RuntimeError(SECRET_IN_BODY)
    r = switch.Runner(mdb, broken, None, None, sleep=lambda s: None)
    assert r.execute(run_id, holder, [switch.Step(1, ("b.example.org",), True, 10, 20)], target_sha256="x") == "error"
    got = the_run(mdb, run_id)
    assert got.message == "run.msg.internal" and got.params == {"error": "RuntimeError"}
    assert runs.acquire(mdb) is not None


# --- undo ----------------------------------------------------------------------------------------

def test_undo_by_the_live_state(mdb):
    f = site()
    run_id, status, _, _ = start(mdb, f)
    assert status == runs.OK
    f.find(1)["certificate_id"] = 30                                     # changed by hand since
    with mdb.connect() as conn:
        original, original_rows = runs.get(conn, run_id), runs.hosts_of(conn, run_id)
    undo = switch.build_undo(load(f), original, original_rows, {"keep.example.org"}, trust())
    assert undo.ok and not undo.plan.problems                             # "shorter" does not apply
    assert [p.id for p in undo.back] == [2, 3, 4]
    assert [(r.npm_host_id, reason, params) for r, reason, params in undo.skip] == [
        (1, "undo.skip.moved", {"cert": 30})]
    holder = runs.acquire(mdb)
    new_id = runs.start(mdb, kind=runs.UNDO, cert_from=20, cert_to=10, cert_from_name="new", cert_to_name="old",
                        actor="admin", hosts_planned=3, undo_of=run_id)
    for row, reason, params in undo.skip:
        runs.host_skipped(mdb, new_id, row.npm_host_id, row.domains, 20, 10, reason, params)
    steps = switch.steps_for(undo.back, 20, 10)
    p = FakeProbe(f)
    assert runner(mdb, f, p).execute(new_id, holder, steps, target_sha256=undo.plan.target.info.sha256,
                                    undo_of=run_id) == runs.OK
    assert [cert_of(f, h) for h in (1, 2, 3, 4)] == [30, 10, 10, 10]
    assert p.calls == [("npm.example.org", 443, "a.example.org")]
    assert {h: r.status for h, r in rows(mdb, run_id).items()} == {2: "reverted", 1: "ok", 3: "reverted",
                                                                  4: "reverted"}
    assert {h: r.status for h, r in rows(mdb, new_id).items()} == {1: "skipped", 2: "ok", 3: "ok", 4: "ok"}
    # a second undo finds nothing left to do
    with mdb.connect() as conn:
        again = switch.build_undo(load(f), runs.get(conn, run_id), runs.hosts_of(conn, run_id), set(), trust())
    assert not again.ok and again.back == []


def test_undo_after_a_stop_also_takes_error_and_pending_rows(mdb):
    f = site()
    f.nginx_fail[(4, 20)] = "answer"
    f.find(4)["meta"]["nginx_online"] = True
    run_id, status, _, _ = start(mdb, f)
    assert status == runs.ERROR
    f.find(4)["certificate_id"] = 20                       # as if putting it back had failed
    with mdb.connect() as conn:
        undo = switch.build_undo(load(f), runs.get(conn, run_id), runs.hosts_of(conn, run_id), set(), trust())
    assert sorted(p.id for p in undo.back) == [1, 2, 3, 4]
    f.find(4)["certificate_id"] = 10                       # putting it back worked after all
    with mdb.connect() as conn:
        undo = switch.build_undo(load(f), runs.get(conn, run_id), runs.hosts_of(conn, run_id), set(), trust())
    assert sorted(p.id for p in undo.back) == [1, 2, 3]
    assert [(r.npm_host_id, reason) for r, reason, _ in undo.skip] == [(4, "undo.skip.back")]


def test_undo_target_gone(mdb):
    f = site()
    run_id, _, _, _ = start(mdb, f)
    f.certs = [c for c in f.certs if c["id"] != 10]
    with mdb.connect() as conn:
        undo = switch.build_undo(load(f), runs.get(conn, run_id), runs.hosts_of(conn, run_id), set(), trust())
    assert not undo.ok and [p.key for p in undo.plan.problems] == ["no_target"]


# --- lock and run records -------------------------------------------------------------------------

def test_lock(mdb):
    a = runs.acquire(mdb)
    assert a and runs.acquire(mdb) is None
    assert runs.heartbeat(mdb, a, 7)
    with mdb.connect() as conn:
        assert runs.lock_busy(conn) == 7
    runs.release(mdb, a)
    b = runs.acquire(mdb)
    assert b and b != a and not runs.heartbeat(mdb, a)
    runs.release(mdb, a)                                                  # someone else's: no effect
    assert runs.acquire(mdb) is None
    # no sign of life for longer than LOCK_STALE: the lock is free again
    with mdb.begin() as conn:
        conn.execute(update(run_lock).values(heartbeat_at=utcnow() - runs.LOCK_STALE - timedelta(seconds=1)))
    with mdb.connect() as conn:
        assert runs.lock_busy(conn) is None
    c = runs.acquire(mdb)
    assert c and not runs.heartbeat(mdb, b)


def test_lost_lock_stops_the_run(mdb):
    f = site()
    holder = runs.acquire(mdb)
    run_id = runs.start(mdb, kind=runs.SWITCH, cert_from=10, cert_to=20, cert_from_name="o", cert_to_name="n",
                        actor="admin", hosts_planned=1)
    runs.release(mdb, holder)
    other = runs.acquire(mdb)
    status = runner(mdb, f).execute(run_id, holder, [switch.Step(1, ("b.example.org",), True, 10, 20)],
                                   target_sha256="x")
    assert status == runs.ERROR and the_run(mdb, run_id).message == "run.msg.lock_lost" and f.puts == []
    assert not runs.acquire(mdb) and runs.heartbeat(mdb, other)            # the other holder keeps it


def test_new_run_marks_a_dead_one_aborted(mdb):
    first = runs.start(mdb, kind=runs.SWITCH, cert_from=1, cert_to=2, cert_from_name="a", cert_to_name="b",
                       actor="admin", hosts_planned=1)
    runs.host_pending(mdb, first, 5, ("a.example.org",), 1, 2)
    second = runs.start(mdb, kind=runs.SWITCH, cert_from=1, cert_to=2, cert_from_name="a", cert_to_name="b",
                        actor="admin", hosts_planned=1)
    with mdb.connect() as conn:
        assert runs.get(conn, first).status == runs.ABORTED and runs.get(conn, second).status == runs.RUNNING
        assert runs.hosts_of(conn, first)[0].status == runs.PENDING            # "sent, result unknown" stays


def test_clean_rules():
    step = switch.Step(1, ("a",), True, 10, 20)
    host = ProxyHost(1, True, ("a",), "http", "h", 80, 20, True, True, False, False, True, False, 0, None, True,
                     False, 0)
    assert switch._clean(host, step, 20) is True
    assert switch._clean(host, step, 10) is None
    assert switch._clean(dataclasses.replace(host, nginx_online=False), step, 20) is False
    assert switch._clean(dataclasses.replace(host, nginx_online=None), step, 20) is None
    off = switch.Step(1, ("a",), False, 10, 20)
    assert switch._clean(dataclasses.replace(host, nginx_online=False), off, 20) is True   # no nginx test


# --- review round 1 ---------------------------------------------------------------------------

def test_unexpected_error_after_the_put_puts_the_host_back(mdb):
    """Anything that goes wrong between PUT and result (here the probe raises something
    that is not a ProbeError) must still put the host back once."""
    f = site()

    def broken_probe(host, port, name):
        raise ValueError("odd")
    run_id, status, _, _ = start(mdb, f, probe=broken_probe)
    got = rows(mdb, run_id)
    assert status == runs.ERROR and list(got) == [2]
    assert got[2].status == "error" and got[2].message == "host.msg.internal"
    assert got[2].params == {"error": "ValueError", "revert": "ok"}
    assert cert_of(f, 2) == 10 and f.puts == [(2, {"certificate_id": 20}), (2, {"certificate_id": 10})]
    assert the_run(mdb, run_id).message == "run.msg.halted"


def test_host_changed_before_its_turn_is_left_alone(mdb):
    """Changed by hand after the preview: no PUT, row `skipped`, the run goes on and the
    probe moves to the next enabled host."""
    f = site()
    plan = switch.build(load(f), 10, 20, set(), trust())
    f.find(2)["certificate_id"] = 30                     # the probe host, moved away after the preview
    steps = switch.steps_for(switch.ordered_selection(plan.selectable, plan.target, set()), 10, 20)
    assert steps[0].host_id == 2 and steps[0].probe
    holder = runs.acquire(mdb)
    run_id = runs.start(mdb, kind=runs.SWITCH, cert_from=10, cert_to=20, cert_from_name="o", cert_to_name="n",
                        actor="admin", hosts_planned=len(steps))
    p = FakeProbe(f)
    status = runner(mdb, f, p).execute(run_id, holder, steps, target_sha256=plan.target.info.sha256)
    got = rows(mdb, run_id)
    assert status == runs.OK
    assert (got[2].status, got[2].message, got[2].params) == ("skipped", "host.msg.moved", {"cert": 30})
    assert 2 not in [h for h, _ in f.puts] and cert_of(f, 2) == 30
    assert p.calls == [("npm.example.org", 443, "b.example.org")]                  # next enabled host
    assert the_run(mdb, run_id).hosts_done == len(steps) - 1


def test_lock_taken_over_during_a_host(mdb, monkeypatch):
    """The lock goes stale during a PUT and another run takes it: the first run finishes
    that host, stops, and keeps the `aborted` the other run gave it."""
    f = site()
    state = {}

    def takeover(hid, body):
        if "other" in state:
            return
        with mdb.begin() as conn:
            conn.execute(update(run_lock).values(heartbeat_at=utcnow() - runs.LOCK_STALE - timedelta(seconds=5)))
        monkeypatch.setattr(runs, "db_now", lambda conn: utcnow() + runs.LOCK_STALE + timedelta(seconds=5))
        state["other"] = runs.acquire(mdb)
        monkeypatch.undo()
        runs.start(mdb, kind=runs.SWITCH, cert_from=1, cert_to=2, cert_from_name="x", cert_to_name="y",
                   actor="admin", hosts_planned=0)
    f.on_put = takeover
    run_id, status, _, _ = start(mdb, f)
    assert state["other"]
    r = the_run(mdb, run_id)
    assert (r.status, r.hosts_done) == ("aborted", 1)              # not overwritten with "error" or "ok"
    assert r.message == "run.msg.lock_lost"                         # it was alive, it lost the lock
    assert [h for h, _ in f.puts] == [2]                            # nothing after the host in progress
    assert rows(mdb, run_id)[2].status == "ok"


def test_heartbeat_between_the_steps_of_a_host(mdb, monkeypatch):
    f = site()
    beats = []
    real = runs.heartbeat
    monkeypatch.setattr(runs, "heartbeat", lambda *a, **k: beats.append(len(f.puts)) or real(*a, **k))
    start(mdb, f, ids={2})                                          # one host, the probe host
    assert beats == [0, 0, 1]          # before the host, after reading it, after the PUT (before the probe)


def test_lock_uses_the_database_clock_on_mysql(mdb, monkeypatch):
    """Two containers with different clocks: a fresh lock must not look stale to the one
    whose clock runs ahead."""
    holder = runs.acquire(mdb)
    assert holder
    monkeypatch.setattr(runs, "utcnow", lambda: utcnow() + runs.LOCK_STALE + timedelta(minutes=1))
    if mdb.dialect.name == "mysql":
        assert runs.acquire(mdb) is None
        with mdb.connect() as conn:
            assert runs.lock_busy(conn) is not None
    else:                                                            # one file on one machine: local clock
        assert runs.acquire(mdb) is not None


# --- review round 2 ---------------------------------------------------------------------------

def test_error_before_the_put_puts_nothing_back(mdb, monkeypatch):
    """An unexpected error while reading the host (nothing sent yet) must not PUT the old
    certificate onto a host that may have been moved elsewhere."""
    f = site()

    def broken(self, host_id):
        raise RuntimeError("odd")
    monkeypatch.setattr(NpmClient, "proxy_host", broken)
    run_id, status, _, _ = start(mdb, f)
    got = rows(mdb, run_id)
    assert status == runs.ERROR and f.puts == []
    assert (got[2].message, got[2].params) == ("host.msg.internal_unsent", {"error": "RuntimeError"})


def test_lock_lost_before_the_put_sends_nothing(mdb, monkeypatch):
    f = site()
    calls = []
    real = runs.heartbeat
    monkeypatch.setattr(runs, "heartbeat", lambda *a, **k: calls.append(1) is None and len(calls) < 2 and real(*a, **k))
    run_id, status, _, _ = start(mdb, f)
    got = rows(mdb, run_id)
    assert status == runs.ERROR and f.puts == [] and got[2].message == "host.msg.lock_lost"
    assert the_run(mdb, run_id).message == "run.msg.lock_lost"


def test_deleted_host_is_skipped(mdb):
    f = site()
    plan = switch.build(load(f), 10, 20, set(), trust())
    f.hosts = [h for h in f.hosts if h["id"] != 1]
    steps = switch.steps_for(switch.ordered_selection(plan.selectable, plan.target, set()), 10, 20)
    holder = runs.acquire(mdb)
    run_id = runs.start(mdb, kind=runs.SWITCH, cert_from=10, cert_to=20, cert_from_name="o", cert_to_name="n",
                        actor="admin", hosts_planned=len(steps))
    assert runner(mdb, f, FakeProbe(f)).execute(run_id, holder, steps, target_sha256=plan.target.info.sha256) == "ok"
    assert (rows(mdb, run_id)[1].status, rows(mdb, run_id)[1].message) == ("skipped", "host.msg.gone")


def test_probe_does_not_move_to_own_or_broken_hosts(mdb):
    """The probe host is moved away; the remaining chosen hosts are ProxyKeep's own and
    one with an nginx error – neither may stand in as probe host."""
    f = site()
    f.find(6)["meta"]["nginx_online"] = False
    plan = switch.build(load(f), 10, 20, {"keep.example.org"}, trust())
    chosen = [p for p in plan.hosts if p.id in (2, 6, 4)]
    steps = switch.steps_for(switch.ordered_selection(chosen, plan.target, {"keep.example.org"}), 10, 20)
    f.find(2)["certificate_id"] = 30
    holder = runs.acquire(mdb)
    run_id = runs.start(mdb, kind=runs.SWITCH, cert_from=10, cert_to=20, cert_from_name="o", cert_to_name="n",
                        actor="admin", hosts_planned=len(steps))
    p = FakeProbe(f)
    runner(mdb, f, p).execute(run_id, holder, steps, target_sha256=plan.target.info.sha256)
    assert p.calls == []


def test_finish_twice_keeps_the_first_result(mdb):
    """Only an `aborted` run gets the "lock lost" text afterwards; a finished one stays."""
    rid = runs.start(mdb, kind=runs.SWITCH, cert_from=1, cert_to=2, cert_from_name="a", cert_to_name="b",
                     actor="admin", hosts_planned=1)
    assert runs.finish(mdb, rid, runs.OK, done=1)
    assert not runs.finish(mdb, rid, runs.ERROR, done=0, message="run.msg.internal")
    r = the_run(mdb, rid)
    assert (r.status, r.message, r.hosts_done) == ("ok", None, 1)


def test_lock_taken_while_the_clock_was_ahead(mdb):
    """Its holder ended, and the clock was set back: nobody waits until that time has come."""
    now = datetime.now(UTC).replace(tzinfo=None)
    assert runs.acquire(mdb, now + timedelta(days=400)) is not None
    with mdb.connect() as conn:
        assert runs.lock_busy(conn) is None
    assert runs.acquire(mdb) is not None and runs.acquire(mdb) is None
