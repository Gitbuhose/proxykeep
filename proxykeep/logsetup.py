# SPDX-License-Identifier: GPL-3.0-or-later
"""Logging to stdout for `docker logs`. Request and response bodies never appear: the
HTTP and SSH client libraries are held at WARNING (their INFO lines name URLs, hosts and
users, and nothing they log at WARNING carries a body), and our own code never logs bodies."""

from __future__ import annotations

import logging
import sys

FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def setup(level: str = "INFO") -> None:
    root = logging.getLogger()
    if not any(getattr(h, "_proxykeep", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter(FORMAT))
        handler._proxykeep = True
        root.addHandler(handler)
    root.setLevel(level)
    for noisy in ("httpx", "httpcore", "multipart", "python_multipart", "asyncssh"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
