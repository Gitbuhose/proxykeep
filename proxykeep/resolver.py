# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve host names the way this container sees them (its own resolver, IPv4 only).

Measured in HomeKeep: AdGuard's default `ratelimit: 20` per /24 silently drops queries, so
a comparison that resolves 40+ names at once looked randomly broken (5 s resolver
timeouts). Hence:

- at most RATE look-ups are started per second, at most WORKERS at a time;
- one comparison spends at most BUDGET seconds; names not done by then count as
  "not checked" and are finished in the background, so the next page view has them;
- answers are kept in memory for TTL seconds; "resolve again" clears them.

getaddrinfo() has no timeout of its own and cannot be cancelled; the small shared thread
pool keeps hanging look-ups from piling up.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass

TTL = 300.0
BUDGET = 3.0
RATE = 15.0
WORKERS = 4


def system_lookup(name: str) -> tuple[str, ...]:
    """IPv4 addresses for a name; () if it does not resolve. No trailing dot: glibc then
    skips /etc/hosts (measured), and entries from Compose's `extra_hosts` live there."""
    try:
        infos = socket.getaddrinfo(name.rstrip("."), None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return ()
    return tuple(dict.fromkeys(str(i[4][0]) for i in infos))


@dataclass(frozen=True)
class Result:
    answers: dict[str, tuple[str, ...] | None]     # None = not checked
    oldest: float | None                           # wall-clock time of the oldest answer used
    unchecked: int

    def get(self, name: str) -> tuple[str, ...] | None:
        return self.answers.get(name)


class Resolver:
    def __init__(self, lookup: Callable[[str], tuple[str, ...]] = system_lookup, *, ttl: float = TTL,
                 budget: float = BUDGET, rate: float = RATE, workers: int = WORKERS,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep):
        self._lookup = lookup
        self.ttl, self.budget, self.rate = ttl, budget, rate
        self._clock, self._sleep = clock, sleep
        self._lock = threading.RLock()     # a finished future runs its callback at once, lock held
        self._cache: dict[str, tuple[float, tuple[str, ...]]] = {}
        self._pending: dict[str, Future] = {}
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pk-dns")

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def _store(self, name: str, fut: Future) -> None:
        with self._lock:
            self._pending.pop(name, None)
            if fut.cancelled() or fut.exception() is not None:
                return
            self._cache[name] = (self._clock(), fut.result())

    def resolve(self, names: Iterable[str]) -> Result:
        start = time.monotonic()
        now = self._clock()
        answers: dict[str, tuple[str, ...] | None] = {}
        oldest: float | None = None
        todo: list[str] = []
        with self._lock:
            for name in dict.fromkeys(n.lower().rstrip(".") for n in names):
                hit = self._cache.get(name)
                if hit and now - hit[0] < self.ttl:
                    answers[name] = hit[1]
                    oldest = hit[0] if oldest is None else min(oldest, hit[0])
                else:
                    todo.append(name)

        futures: dict[str, Future] = {}
        gap = 1.0 / self.rate
        for i, name in enumerate(todo):
            if time.monotonic() - start >= self.budget:
                break
            if i:
                self._sleep(gap)
            with self._lock:
                fut = self._pending.get(name)
                if fut is None:
                    fut = self._pool.submit(self._lookup, name)
                    self._pending[name] = fut
                    fut.add_done_callback(lambda f, n=name: self._store(n, f))
            futures[name] = fut
        if futures:
            wait(futures.values(), timeout=max(0.0, self.budget - (time.monotonic() - start)))
        unchecked = 0
        for name in todo:
            fut = futures.get(name)
            if fut is not None and fut.done() and not fut.cancelled() and fut.exception() is None:
                answers[name] = fut.result()
                t = self._clock()
                oldest = t if oldest is None else min(oldest, t)
            else:
                answers[name] = None
                unchecked += 1
        return Result(answers, oldest, unchecked)
