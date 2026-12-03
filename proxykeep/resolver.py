# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve host names the way this container sees them (its own resolver, IPv4 only).

Measured in HomeKeep: AdGuard's default `ratelimit: 20` per /24 silently drops queries, so
a comparison that resolves 40+ names at once looked randomly broken (5 s resolver
timeouts). Hence:

- at most RATE look-ups are started per second – across all page views at once – and
  at most WORKERS run at a time;
- one comparison spends at most BUDGET seconds; names not answered by then count as
  "not checked". Look-ups already started finish in the background, so the next page
  view has them; names not started yet wait for the next view;
- answers are kept in memory for TTL seconds; "resolve again" clears them. A temporary
  failure (no answer from the DNS server, e.g. a query dropped by a rate limit) is not
  kept and counts as "not checked"; only "this name does not exist" counts as no answer.

getaddrinfo() has no timeout of its own and cannot be cancelled; the small shared thread
pool keeps hanging look-ups from piling up.
"""

from __future__ import annotations

import errno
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


# getaddrinfo answers that mean "this name has no IPv4 address"; anything else (EAI_AGAIN,
# EAI_FAIL, ...) is a temporary failure and raises, so it is neither cached nor shown as
# "no answer".
NO_SUCH_NAME = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME),
                getattr(socket, "EAI_ADDRFAMILY", socket.EAI_NONAME)}


def system_lookup(name: str) -> tuple[str, ...]:
    """IPv4 addresses for a name; () if it does not exist. No trailing dot: glibc then
    skips /etc/hosts (measured), and entries from Compose's `extra_hosts` live there."""
    try:
        infos = socket.getaddrinfo(name.rstrip("."), None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except UnicodeError:
        return ()                            # not a valid name at all
    except socket.gaierror as exc:
        if exc.errno in NO_SUCH_NAME:
            return ()
        raise
    except OSError as exc:
        raise OSError(errno.EIO, "look-up failed") from exc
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
        self._next_start = 0.0               # monotonic time of the next allowed start (shared)
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pk-dns")

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def _fresh(self, name: str, now: float) -> tuple[float, tuple[str, ...]] | None:
        hit = self._cache.get(name)
        if hit and now - hit[0] < self.ttl:
            return hit
        if hit:
            del self._cache[name]
        return None

    def peek(self, name: str) -> tuple[str, ...] | None:
        """The cached answer only, never a look-up (for pages that must not wait)."""
        with self._lock:
            hit = self._fresh(name.lower().rstrip("."), self._clock())
        return hit[1] if hit else None

    def _slot(self, deadline: float) -> bool:
        """Wait for the next start slot (shared by all callers); False if it comes after
        the deadline."""
        with self._lock:
            at = max(self._next_start, time.monotonic())
            if at >= deadline:
                return False
            self._next_start = at + 1.0 / self.rate
        wait_for = at - time.monotonic()
        if wait_for > 0:
            self._sleep(wait_for)
        return True

    def _store(self, name: str, fut: Future) -> None:
        with self._lock:
            self._pending.pop(name, None)
            if fut.cancelled() or fut.exception() is not None:
                return
            self._cache[name] = (self._clock(), fut.result())

    def resolve(self, names: Iterable[str]) -> Result:
        """Names in the given order; put the important ones (the rewrite target) first."""
        deadline = time.monotonic() + self.budget
        answers: dict[str, tuple[str, ...] | None] = {}
        oldest: float | None = None
        futures: dict[str, Future] = {}
        todo = list(dict.fromkeys(n.lower().rstrip(".") for n in names))

        def take(name: str, hit: tuple[float, tuple[str, ...]]) -> None:
            nonlocal oldest
            answers[name] = hit[1]
            oldest = hit[0] if oldest is None else min(oldest, hit[0])

        for name in todo:
            with self._lock:                 # checked right before starting: another view may have it now
                hit = self._fresh(name, self._clock())
                fut = self._pending.get(name)
            if hit:
                take(name, hit)
                continue
            if fut is None:
                if not self._slot(deadline):
                    break
                with self._lock:
                    hit = self._fresh(name, self._clock())
                    fut = self._pending.get(name)
                    if hit is None and fut is None:
                        fut = self._pool.submit(self._lookup, name)
                        self._pending[name] = fut
                        fut.add_done_callback(lambda f, n=name: self._store(n, f))
                if hit:
                    take(name, hit)
                    continue
            futures[name] = fut
        if futures:
            wait(futures.values(), timeout=max(0.0, deadline - time.monotonic()))
        unchecked = 0
        for name in todo:
            if name in answers:
                continue
            fut = futures.get(name)
            if fut is not None and fut.done() and not fut.cancelled() and fut.exception() is None:
                take(name, (self._clock(), fut.result()))
            else:
                answers[name] = None
                unchecked += 1
        return Result(answers, oldest, unchecked)
