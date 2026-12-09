# SPDX-License-Identifier: GPL-3.0-or-later
"""The log of host and rewrite changes (stage 3), table `change_action`.

Same rules as the certificate log (proxykeep.certactions): a row is written as `running`
*before* the first call to NPM or the DNS server; the id of a host NPM created is stored
right after NPM answered, so a row left in `running` names the host to look at. `before`
and `after` hold the changed entry (names, forward, options, rewrite) as JSON – never a
secret, never an answer of NPM as it came. Messages are translation keys with JSON
parameters. Times come from the database clock on MySQL. Nothing is deleted; the running
user needs SELECT, INSERT and UPDATE only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Connection, Engine, and_, insert, or_, select, update

from proxykeep.db.tables import change_action
from proxykeep.runs import _dump, _params, db_now

HOST_CREATE, HOST_DELETE = "host_create", "host_delete"
REWRITE_ADD, REWRITE_UPDATE, REWRITE_DELETE = "rewrite_add", "rewrite_update", "rewrite_delete"
RUNNING, OK, ERROR = "running", "ok", "error"
# Longest a change can take in one request, with every NPM call at its 40 s deadline
# (providers.call_deadline): list, create, list after a lost answer, two reads back and up to
# ten more while NPM's nginx test runs, delete again, plus a second sign-in – about 11
# minutes – then the rewrites (each a list, a write and a list, at most 20 s each) on a row
# of their own. A row still `running` after this is from a process that ended.
STALE = timedelta(minutes=15)


@dataclass(frozen=True)
class Change:
    id: int
    kind: str
    parent_id: int | None
    subject: str
    npm_host_id: int | None
    before: dict | None
    after: dict | None
    actor: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    message: str | None
    params: dict


def _state(text: str | None) -> dict | None:
    if not text:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _change(row) -> Change:
    m = row._mapping
    return Change(m["id"], m["kind"], m["parent_id"], m["subject"], m["npm_host_id"], _state(m["before_state"]),
                  _state(m["after_state"]), m["actor"], m["started_at"], m["finished_at"], m["status"],
                  m["message"], _params(m["params"]))


def _json(state: dict | None) -> str | None:
    return json.dumps(state, separators=(",", ":"), sort_keys=True) if state is not None else None


def start(engine: Engine, *, kind: str, subject: str, actor: str, before: dict | None = None,
          after: dict | None = None, parent_id: int | None = None, npm_host_id: int | None = None,
          params: dict | None = None) -> int:
    with engine.begin() as conn:
        return conn.execute(insert(change_action).values(
            kind=kind, parent_id=parent_id, subject=subject[:255], npm_host_id=npm_host_id,
            before_state=_json(before), after_state=_json(after), actor=actor[:64], started_at=db_now(conn),
            finished_at=None, status=RUNNING, message=None, params=_dump(params))).inserted_primary_key[0]


def set_npm_id(engine: Engine, change_id: int, npm_host_id: int) -> None:
    with engine.begin() as conn:
        conn.execute(update(change_action).where(change_action.c.id == change_id).values(npm_host_id=npm_host_id))


def finish(engine: Engine, change_id: int, status: str, *, message: str | None = None,
           params: dict | None = None, after: dict | None = None) -> None:
    """End a change; `params` are merged into the ones given at the start. `after`, if
    given, replaces the planned state with the one read back."""
    with engine.begin() as conn:
        row = conn.execute(select(change_action.c.params).where(change_action.c.id == change_id)).first()
        merged = {**(_params(row[0]) if row else {}), **(params or {})}
        values = {"status": status, "finished_at": db_now(conn), "message": message, "params": _dump(merged)}
        if after is not None:
            values["after_state"] = _json(after)
        conn.execute(update(change_action).where(and_(change_action.c.id == change_id,
                                                      change_action.c.status == RUNNING)).values(**values))


def merge_params(engine: Engine, change_id: int, params: dict) -> None:
    """Add parameters to a row that may already be finished (the rewrites of a host)."""
    with engine.begin() as conn:
        row = conn.execute(select(change_action.c.params).where(change_action.c.id == change_id)).first()
        if row is not None:
            conn.execute(update(change_action).where(change_action.c.id == change_id)
                         .values(params=_dump({**_params(row[0]), **params})))


def get(conn: Connection, change_id: int) -> Change | None:
    row = conn.execute(select(change_action).where(change_action.c.id == change_id)).first()
    return _change(row) if row else None


def children(conn: Connection, parent_id: int) -> list[Change]:
    rows = conn.execute(select(change_action).where(change_action.c.parent_id == parent_id)
                        .order_by(change_action.c.id)).all()
    return [_change(r) for r in rows]


def recent(conn: Connection, limit: int = 100) -> list[Change]:
    rows = conn.execute(select(change_action).order_by(change_action.c.id.desc()).limit(limit)).all()
    return [_change(r) for r in rows]


def unfinished(conn: Connection, now: datetime | None = None) -> list[Change]:
    """Changes still `running` longer than any request can take: the process ended."""
    limit = (now or db_now(conn)) - STALE
    if limit.tzinfo is not None:
        limit = limit.replace(tzinfo=None)
    rows = conn.execute(select(change_action).where(and_(change_action.c.status == RUNNING,
                                                         change_action.c.started_at < limit))
                        .order_by(change_action.c.id.desc())).all()
    return [_change(r) for r in rows]


def later_of(conn: Connection, change: Change) -> list[Change]:
    """Changes after this one that touch the same host or rewrite (for undo: a later change
    makes the log row stale)."""
    cond = change_action.c.subject == change.subject
    if change.npm_host_id is not None:
        cond = or_(cond, change_action.c.npm_host_id == change.npm_host_id)
    rows = conn.execute(select(change_action).where(and_(change_action.c.id > change.id, cond))
                        .order_by(change_action.c.id)).all()
    return [_change(r) for r in rows]
