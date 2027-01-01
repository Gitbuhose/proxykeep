# SPDX-License-Identifier: GPL-3.0-or-later
"""The lines of `proxykeep check` about agent targets: does their port answer inside the container,
with the certificate the agents know, and is every target heard of?"""

from __future__ import annotations

import contextlib
import hashlib
import os
import socket
import ssl
from datetime import UTC, datetime

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError

from proxykeep.acme.keystore import KeyStoreError
from proxykeep.agents import setup, targets
from proxykeep.agents.vault import Vault
from proxykeep.config import Settings
from proxykeep.db.engine import make_engine

OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"
Line = tuple[str, str, str]                  # state, name, text


def lines(settings: Settings, now: datetime | None = None) -> list[Line] | None:
    """None if there are no agent targets, as before the first start."""
    with contextlib.suppress(ArgumentError):                # make_engine says what is wrong with it
        url = make_url(settings.database_url)
        if url.get_backend_name() == "sqlite" and not os.path.exists(url.database or ""):
            return None                                     # connecting would make the file
    engine = make_engine(settings.database_url, settings.database_password)
    try:
        with engine.connect() as conn:
            rows = targets.all_rows(conn)
    except SQLAlchemyError:
        return [(WARN, "database", 'the targets cannot be read, see "proxykeep db-status"')]
    finally:
        engine.dispose()
    if not rows:
        return None
    if not settings.agent_port:
        return [(FAIL, "port", "AGENT_PORT=0, but there are targets with an agent")]
    now, out = now or datetime.now(UTC), [_port(settings)]
    out.append((INFO, "address", settings.agent_address or "AGENT_ADDRESS is not set, the page proposes the "
                                                           "browser's address"))
    return out + [_target(r, now) for r in rows]


def _answers(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), timeout=4).close()
    except OSError:
        return False
    return True


def _port(settings: Settings) -> Line:
    port = settings.agent_port
    host = {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}.get(  # noqa: S104 - wildcard: ask loopback
        settings.listen_host, settings.listen_host)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE      # compared below, as an agent does it
    try:
        with (socket.create_connection((host, port), timeout=4) as raw,
              context.wrap_socket(raw) as tls):
            seen = hashlib.sha256(tls.getpeercert(binary_form=True) or b"").hexdigest()
    except OSError:
        if not _answers(host, settings.listen_port):
            return INFO, "port", "not checked: ProxyKeep does not run in this container (use docker compose exec)"
        return FAIL, "port", f"nothing answers on port {port} in the container, see the log of ProxyKeep"
    try:
        known = Vault(settings.data_dir).identity(make=False).sha256
    except KeyStoreError as exc:
        return FAIL, "port", f"the certificate in /data/agents cannot be read ({exc.code})"
    if seen != known:
        return FAIL, "port", f"port {port} shows another certificate than the one in /data/agents; restart ProxyKeep"
    return OK, "port", f"port {port} answers, certificate SHA-256 {known[:16]}…"


def _target(r: targets.Row, now: datetime) -> Line:
    if not r.paired:
        return WARN, "target", f"{r.name}: not connected yet"
    seen = f"last seen {r.seen_at:%Y-%m-%d %H:%M} UTC" if r.seen_at else "never seen"
    if r.silent(now):
        return WARN, "target", f"{r.name}: {seen}"
    old = "" if r.version == setup.agent_version() else f", agent {r.version or '?'} is outdated"
    return OK, "target", f"{r.name}: {seen}{old}"
