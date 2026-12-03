# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolving with a time budget, a start rate and a short-lived cache."""

import socket
import threading
import time

import pytest

from proxykeep import resolver as resolver_mod
from proxykeep.resolver import Resolver, system_lookup


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def test_cache_and_ttl():
    calls = []
    clock = Clock()
    r = Resolver(lambda n: calls.append(n) or ("192.0.2.1",), clock=clock, sleep=lambda s: None)
    res = r.resolve(["A.example.org.", "a.example.org", "b.example.org"])
    assert res.get("a.example.org") == ("192.0.2.1",) and res.unchecked == 0
    assert sorted(calls) == ["a.example.org", "b.example.org"]            # once each, lower case
    r.resolve(["a.example.org"])
    assert len(calls) == 2                                                # from the cache
    clock.now += 301
    r.resolve(["a.example.org"])
    assert len(calls) == 3                                                # TTL over
    r.clear()
    r.resolve(["a.example.org"])
    assert len(calls) == 4


def test_unresolvable_is_an_empty_answer():
    r = Resolver(lambda n: (), sleep=lambda s: None)
    assert r.resolve(["x.example.org"]).get("x.example.org") == ()


def test_starts_are_spaced_by_the_rate():
    starts = []
    r = Resolver(lambda n: starts.append(time.monotonic()) or ("192.0.2.1",), rate=20)
    r.resolve([f"h{i}.example.org" for i in range(5)])
    assert len(starts) == 5
    assert max(starts) - min(starts) >= 4 * 0.05 * 0.9


def test_the_rate_holds_across_page_views_at_once():
    """Two tabs (or a double click on "resolve again") must not double the rate."""
    starts = []
    r = Resolver(lambda n: starts.append(time.monotonic()) or ("192.0.2.1",), rate=20)
    threads = [threading.Thread(target=r.resolve, args=([f"{t}{i}.example.org" for i in range(5)],))
               for t in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    starts.sort()
    assert len(starts) == 10
    assert starts[-1] - starts[0] >= 9 * 0.05 * 0.9


def test_a_name_is_looked_up_once_even_from_two_views():
    calls = []
    gate = threading.Event()

    def slow(name):
        calls.append(name)
        gate.wait(2)
        return ("192.0.2.1",)

    r = Resolver(slow, budget=1.0)
    threads = [threading.Thread(target=r.resolve, args=(["same.example.org"],)) for _ in range(3)]
    for t in threads:
        t.start()
    time.sleep(0.2)
    gate.set()
    for t in threads:
        t.join()
    assert calls == ["same.example.org"]


def test_budget_leaves_names_unchecked_and_finishes_them_in_the_background():
    release = threading.Event()

    def slow(name):
        if name.startswith("slow"):
            release.wait(5)
        return ("192.0.2.7",)

    r = Resolver(slow, budget=0.3, sleep=lambda s: None)
    start = time.monotonic()
    res = r.resolve(["fast.example.org", "slow.example.org"])
    assert time.monotonic() - start < 2
    assert res.get("fast.example.org") == ("192.0.2.7",)
    assert res.get("slow.example.org") is None and res.unchecked == 1
    release.set()
    for _ in range(50):
        if r.resolve(["slow.example.org"]).get("slow.example.org"):
            break
        time.sleep(0.05)
    assert r.resolve(["slow.example.org"]).get("slow.example.org") == ("192.0.2.7",)


def test_budget_stops_new_starts():
    seen = []
    r = Resolver(lambda n: seen.append(n) or (), budget=0.25, rate=10)     # a start every 0.1 s
    res = r.resolve([f"h{i}.example.org" for i in range(10)])
    time.sleep(0.2)                                                       # let started look-ups finish
    assert 2 <= len(seen) <= 4
    assert res.unchecked == 10 - len([n for n in res.answers.values() if n is not None])
    assert res.unchecked >= 6


def test_a_failing_lookup_counts_as_unchecked():
    def boom(name):
        raise RuntimeError("resolver crashed")
    res = Resolver(boom, sleep=lambda s: None).resolve(["x.example.org"])
    assert res.get("x.example.org") is None and res.unchecked == 1


def test_peek_never_looks_up():
    calls = []
    r = Resolver(lambda n: calls.append(n) or ("192.0.2.1",), sleep=lambda s: None)
    assert r.peek("a.example.org") is None and calls == []
    r.resolve(["a.example.org"])
    assert r.peek("A.example.org.") == ("192.0.2.1",) and calls == ["a.example.org"]


def test_temporary_failure_is_not_cached(monkeypatch):
    answers = iter([socket.gaierror(socket.EAI_AGAIN, "Temporary failure"), [(2, 1, 6, "", ("192.0.2.5", 0))]])

    def fake_getaddrinfo(*a, **kw):
        item = next(answers)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(resolver_mod.socket, "getaddrinfo", fake_getaddrinfo)
    r = Resolver(sleep=lambda s: None)
    first = r.resolve(["x.example.org"])
    assert first.get("x.example.org") is None and first.unchecked == 1           # not "no answer"
    assert r.resolve(["x.example.org"]).get("x.example.org") == ("192.0.2.5",)   # tried again


@pytest.mark.parametrize("code", [socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)])
def test_name_that_does_not_exist_is_an_empty_answer(monkeypatch, code):
    def fake_getaddrinfo(*a, **kw):
        raise socket.gaierror(code, "no such name")
    monkeypatch.setattr(resolver_mod.socket, "getaddrinfo", fake_getaddrinfo)
    assert system_lookup("gone.example.org") == ()


def test_system_lookup_without_network():
    assert system_lookup("a" * 70 + ".example.org") == ()                 # label too long: refused locally
    assert "127.0.0.1" in system_lookup("localhost")


def test_overlapping_views_do_not_use_up_slots_for_the_same_names():
    """Three views of the same names: every name is looked up once, every view gets every
    answer within its budget (before the fix, waiting views burnt slots of their own)."""
    calls = []
    lock = threading.Lock()

    def lookup(name):
        with lock:
            calls.append(name)
        return ("192.0.2.1",)

    r = Resolver(lookup, rate=20, budget=2.0)
    names = [f"h{i}.example.org" for i in range(20)]               # 1 s of slots for one view
    results = []
    threads = [threading.Thread(target=lambda: results.append(r.resolve(names))) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(calls) == sorted(names)
    assert [res.unchecked for res in results] == [0, 0, 0]


def test_names_after_the_deadline_still_come_from_the_cache():
    r = Resolver(lambda n: ("192.0.2.1",), rate=10, budget=0.15)
    r.resolve(["late.example.org"])                                # cached now
    res = r.resolve([f"h{i}.example.org" for i in range(5)] + ["late.example.org"])
    assert res.get("late.example.org") == ("192.0.2.1",)
