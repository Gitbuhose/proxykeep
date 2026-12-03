# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolving with a time budget, a start rate and a short-lived cache."""

import threading
import time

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
    gaps = []
    r = Resolver(lambda n: ("192.0.2.1",), rate=10, sleep=gaps.append)
    r.resolve([f"h{i}.example.org" for i in range(4)])
    assert gaps == [0.1, 0.1, 0.1]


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
    r = Resolver(lambda n: seen.append(n) or (), budget=0.2, sleep=lambda s: time.sleep(0.15))
    res = r.resolve([f"h{i}.example.org" for i in range(10)])
    assert len(seen) < 10 and res.unchecked == 10 - len(seen)


def test_a_failing_lookup_counts_as_unchecked():
    def boom(name):
        raise RuntimeError("resolver crashed")
    res = Resolver(boom, sleep=lambda s: None).resolve(["x.example.org"])
    assert res.get("x.example.org") is None and res.unchecked == 1


def test_system_lookup_without_network():
    assert system_lookup("a" * 70 + ".example.org") == ()                 # label too long: refused locally
    assert "127.0.0.1" in system_lookup("localhost")
