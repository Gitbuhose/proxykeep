# SPDX-License-Identifier: GPL-3.0-or-later
"""Logging to stdout for `docker logs`. Request and response bodies never appear: the
HTTP and SSH client libraries are held at WARNING (their INFO lines name URLs, hosts and
users, and nothing they log at WARNING carries a body), and our own code never logs bodies."""

from __future__ import annotations

import logging
import sys
import threading
import time

FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


class Brake(logging.Filter):
    """Lets at most `burst` records with the same first line through per `period` seconds
    and says with the next one how many it held back. It sits on the logger `asyncio`:
    with no file descriptor left, the event loop reports every connection it cannot
    accept, with a traceback, thousands of times a second (measured: 96 MB of log in
    23 s). Nothing is held back in normal operation."""

    def __init__(self, burst: int = 5, period: float = 60.0, clock=time.monotonic) -> None:
        super().__init__()
        self.burst, self.period, self.clock = burst, period, clock
        self.lock = threading.Lock()
        self.seen: dict[str, list] = {}      # first line -> [start of the period, let through, held back]

    def filter(self, record: logging.LogRecord) -> bool:
        key = str(record.msg).split("\n", 1)[0][:200]
        with self.lock:
            now = self.clock()
            if key not in self.seen and len(self.seen) >= 100:
                self.seen.clear()
            state = self.seen.setdefault(key, [now, 0, 0])
            if now - state[0] >= self.period:
                state[0], state[1] = now, 0
            if state[1] >= self.burst:
                state[2] += 1
                return False
            state[1] += 1
            held, state[2] = state[2], 0
        if held:
            record.msg, record.args = "%s", (f"{record.getMessage()}\n({held} more like this were not logged)",)
        return True


def setup(level: str = "INFO") -> None:
    root = logging.getLogger()
    if not any(getattr(h, "_proxykeep", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter(FORMAT))
        handler._proxykeep = True
        root.addHandler(handler)
    root.setLevel(level)
    loop_log = logging.getLogger("asyncio")
    if not any(isinstance(f, Brake) for f in loop_log.filters):
        loop_log.addFilter(Brake())
    for noisy in ("httpx", "httpcore", "multipart", "python_multipart", "asyncssh"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
