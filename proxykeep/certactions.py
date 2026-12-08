# SPDX-License-Identifier: GPL-3.0-or-later
"""The log of certificate uploads and deletions (stage 2b), table `cert_action`.

A row is written as `running` *before* the first call to NPM. For an upload, the id of
the entry NPM created is stored right after NPM answered, so a row left in `running`
(the process ended half-way) names the entry to look at in NPM. Keys and certificates
are never stored, only name, SHA-256 and expiry. Messages are translation keys with JSON
parameters, never text from NPM. Times come from the database clock on MySQL (like the
switch lock), so `unfinished()` agrees across containers. Nothing is deleted; the running user needs SELECT,
INSERT and UPDATE only.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Connection, Engine, and_, insert, select, update

from proxykeep.db.tables import cert_action
from proxykeep.runs import _dump, _params, db_now

UPLOAD, DELETE = "upload", "delete"
RUNNING, OK, ERROR = "running", "ok", "error"
# Longest an action can take in one request: sign-in, create, upload, read back and
# delete again (plus one more sign-in and retry), each at most 40 s
# (providers.call_deadline). A row still `running` after this is from a process that ended.
STALE = timedelta(minutes=5)


@dataclass(frozen=True)
class Action:
    id: int
    kind: str
    npm_cert_id: int | None
    name: str
    sha256: str | None
    not_after: datetime | None
    actor: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    message: str | None
    params: dict


def _action(row) -> Action:
    m = row._mapping
    return Action(m["id"], m["kind"], m["npm_cert_id"], m["name"], m["sha256"], m["not_after"], m["actor"],
                  m["started_at"], m["finished_at"], m["status"], m["message"], _params(m["params"]))


def _naive(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=None) if value is not None and value.tzinfo is not None else value


def start(engine: Engine, *, kind: str, name: str, actor: str, npm_cert_id: int | None = None,
          sha256: str | None = None, not_after: datetime | None = None, params: dict | None = None) -> int:
    with engine.begin() as conn:
        return conn.execute(insert(cert_action).values(
            kind=kind, npm_cert_id=npm_cert_id, name=name[:255], sha256=sha256, not_after=_naive(not_after),
            actor=actor[:64], started_at=db_now(conn), finished_at=None, status=RUNNING, message=None,
            params=_dump(params))).inserted_primary_key[0]


def set_npm_id(engine: Engine, action_id: int, npm_cert_id: int) -> None:
    with engine.begin() as conn:
        conn.execute(update(cert_action).where(cert_action.c.id == action_id).values(npm_cert_id=npm_cert_id))


def finish(engine: Engine, action_id: int, status: str, *, message: str | None = None,
           params: dict | None = None) -> None:
    """End an action; `params` are merged into the ones given at the start (the hints)."""
    with engine.begin() as conn:
        row = conn.execute(select(cert_action.c.params).where(cert_action.c.id == action_id)).first()
        merged = {**(_params(row[0]) if row else {}), **(params or {})}
        conn.execute(update(cert_action).where(and_(cert_action.c.id == action_id,
                                                    cert_action.c.status == RUNNING))
                     .values(status=status, finished_at=db_now(conn), message=message, params=_dump(merged)))


def get(conn: Connection, action_id: int) -> Action | None:
    row = conn.execute(select(cert_action).where(cert_action.c.id == action_id)).first()
    return _action(row) if row else None


def recent(conn: Connection, limit: int = 100) -> list[Action]:
    rows = conn.execute(select(cert_action).order_by(cert_action.c.id.desc()).limit(limit)).all()
    return [_action(r) for r in rows]


def unfinished(conn: Connection, now: datetime | None = None) -> list[Action]:
    """Actions still `running` longer than any request can take: the process ended."""
    limit = (now or db_now(conn)) - STALE
    rows = conn.execute(select(cert_action).where(and_(cert_action.c.status == RUNNING,
                                                       cert_action.c.started_at < _naive(limit)))
                        .order_by(cert_action.c.id.desc())).all()
    return [_action(r) for r in rows]
