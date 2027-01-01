# SPDX-License-Identifier: GPL-3.0-or-later
"""Switch runs in the database: the lock, one row per run and one per host.

The lock is one row in `run_lock`, taken with a conditional UPDATE, so it also holds
between two containers on the same MySQL database. The holder renews `heartbeat_at`
before every host and between the steps of a host (at most one NPM call between two
renewals); a lock whose heartbeat is older than LOCK_STALE counts as free (the
process died). Lock times come from the database clock on MySQL, so two containers with
different clocks still agree; SQLite is one file on one machine. A run left in `running`
without a live lock "did not finish"; the next run marks it `aborted`.

A host row is written as `pending` *before* its PUT goes to NPM. A `pending` row after an
abort therefore means: the request was sent, its outcome is unknown. Undo works from
these rows. Nothing is deleted.

Messages are translation keys with JSON parameters, never text from NPM.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Connection, Engine, and_, func, insert, or_, select, text, update
from sqlalchemy.exc import IntegrityError

from proxykeep.db.engine import utcnow
from proxykeep.db.tables import run, run_host, run_lock

LOCK_NAME = "switch"
LOCK_STALE = timedelta(seconds=180)     # renewed between the steps of a host; one NPM call has at most 40 s

RUNNING, OK, ERROR, ABORTED = "running", "ok", "error", "aborted"
PENDING, REVERTED, SKIPPED = "pending", "reverted", "skipped"
SWITCH, UNDO = "switch", "undo"


@dataclass(frozen=True)
class Run:
    id: int
    kind: str
    cert_from: int
    cert_to: int
    cert_from_name: str
    cert_to_name: str
    undo_of: int | None
    actor: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    hosts_planned: int
    hosts_done: int
    message: str | None
    params: dict


@dataclass(frozen=True)
class RunHost:
    id: int
    run_id: int
    npm_host_id: int
    domains: tuple[str, ...]
    cert_from: int
    cert_to: int
    status: str
    nginx_online: bool | None
    duration_ms: int | None
    message: str | None
    params: dict
    at: datetime


def _params(text: str | None) -> dict:
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _dump(params: dict | None) -> str | None:
    return json.dumps(params, separators=(",", ":"), sort_keys=True) if params else None


def _run(row) -> Run:
    m = row._mapping
    return Run(m["id"], m["kind"], m["cert_from"], m["cert_to"], m["cert_from_name"], m["cert_to_name"],
               m["undo_of"], m["actor"], m["started_at"], m["finished_at"], m["status"], m["hosts_planned"],
               m["hosts_done"], m["message"], _params(m["params"]))


def _host(row) -> RunHost:
    m = row._mapping
    online = m["nginx_online"]
    return RunHost(m["id"], m["run_id"], m["npm_host_id"], tuple(d for d in m["domains"].split(",") if d),
                   m["cert_from"], m["cert_to"], m["status"], None if online is None else bool(online),
                   m["duration_ms"], m["message"], _params(m["params"]), m["at"])


# --- lock --------------------------------------------------------------------------------------

def db_now(conn: Connection) -> datetime:
    """Now in UTC, from the database on MySQL (shared by every container), else local."""
    if conn.dialect.name == "mysql":
        value = conn.execute(text("SELECT UTC_TIMESTAMP()")).scalar()
        if isinstance(value, datetime):
            return value.replace(microsecond=0)
    return utcnow()


def acquire(engine: Engine, now: datetime | None = None, *, name: str = LOCK_NAME) -> str | None:
    """Take a lock (the switch lock unless `name` says otherwise); returns the holder token,
    or None if someone holds it."""
    holder = secrets.token_hex(16)
    try:
        with engine.begin() as conn:
            if conn.execute(select(run_lock.c.name).where(run_lock.c.name == name)).first() is None:
                conn.execute(insert(run_lock).values(name=name, holder=None, run_id=None, heartbeat_at=None))
    except IntegrityError:
        pass                                       # created at the same moment by someone else
    with engine.begin() as conn:
        now = now or db_now(conn)
        got = conn.execute(
            update(run_lock)
            .where(run_lock.c.name == name)
            .where(or_(run_lock.c.holder.is_(None), run_lock.c.heartbeat_at.is_(None),
                       run_lock.c.heartbeat_at < now - LOCK_STALE,
                       run_lock.c.heartbeat_at > now + LOCK_STALE))       # the clock was set back
            .values(holder=holder, run_id=None, heartbeat_at=now)).rowcount
    return holder if got == 1 else None


def heartbeat(engine: Engine, holder: str, run_id: int | None = None, *, name: str = LOCK_NAME) -> bool:
    """Renew the lock; False if it is no longer ours (it went stale and someone took it)."""
    with engine.begin() as conn:
        values = {"heartbeat_at": db_now(conn)}
        if run_id is not None:
            values["run_id"] = run_id
        return conn.execute(update(run_lock).where(and_(run_lock.c.name == name, run_lock.c.holder == holder))
                            .values(**values)).rowcount == 1


def release(engine: Engine, holder: str, *, name: str = LOCK_NAME) -> None:
    with engine.begin() as conn:
        conn.execute(update(run_lock).where(and_(run_lock.c.name == name, run_lock.c.holder == holder))
                     .values(holder=None, heartbeat_at=None))


def lock_busy(conn: Connection, now: datetime | None = None) -> int | None:
    """The run id (or 0) that holds a live lock, else None."""
    now = now or db_now(conn)
    row = conn.execute(select(run_lock).where(run_lock.c.name == LOCK_NAME)).first()
    if row is None or row.holder is None or row.heartbeat_at is None or abs(now - row.heartbeat_at) > LOCK_STALE:
        return None
    return row.run_id or 0


# --- runs ------------------------------------------------------------------------------------

def _abort_dead(conn: Connection, now: datetime) -> None:
    conn.execute(update(run).where(run.c.status == RUNNING)
                 .values(status=ABORTED, finished_at=now, message="run.msg.aborted"))


def abort_dead(engine: Engine) -> None:
    """Only call while holding the lock: every run still `running` is then dead."""
    with engine.begin() as conn:
        _abort_dead(conn, utcnow())


def start(engine: Engine, *, kind: str, cert_from: int, cert_to: int, cert_from_name: str, cert_to_name: str,
          actor: str, hosts_planned: int, undo_of: int | None = None) -> int:
    """Create a run. Only call while holding the lock: every other run still `running`
    is then dead and is marked `aborted`."""
    now = utcnow()
    with engine.begin() as conn:
        _abort_dead(conn, now)
        return conn.execute(insert(run).values(
            kind=kind, cert_from=cert_from, cert_to=cert_to, cert_from_name=cert_from_name[:255],
            cert_to_name=cert_to_name[:255], undo_of=undo_of, actor=actor[:64], started_at=now, finished_at=None,
            status=RUNNING, hosts_planned=hosts_planned, hosts_done=0, message=None, params=None,
        )).inserted_primary_key[0]


def finish(engine: Engine, run_id: int, status: str, *, done: int, message: str | None = None,
           params: dict | None = None) -> bool:
    """End a run. A run another one has marked `aborted` meanwhile (its lock had gone
    stale) keeps that status; only the count of switched hosts is brought up to date."""
    with engine.begin() as conn:
        ended = conn.execute(update(run).where(and_(run.c.id == run_id, run.c.status == RUNNING)).values(
            status=status, finished_at=utcnow(), hosts_done=done, message=message, params=_dump(params))).rowcount
        if not ended:                                 # marked aborted by a run that took the stale lock
            conn.execute(update(run).where(and_(run.c.id == run_id, run.c.status == ABORTED))
                         .values(hosts_done=done, message="run.msg.lock_lost", params=None))
    return bool(ended)


def progress(engine: Engine, run_id: int, done: int) -> None:
    with engine.begin() as conn:
        conn.execute(update(run).where(run.c.id == run_id).values(hosts_done=done))


def host_pending(engine: Engine, run_id: int, npm_host_id: int, domains, cert_from: int, cert_to: int) -> int:
    with engine.begin() as conn:
        return conn.execute(insert(run_host).values(
            run_id=run_id, npm_host_id=npm_host_id, domains=",".join(domains), cert_from=cert_from,
            cert_to=cert_to, status=PENDING, nginx_online=None, duration_ms=None, message=None, params=None,
            at=utcnow())).inserted_primary_key[0]


def host_skipped(engine: Engine, run_id: int, npm_host_id: int, domains, cert_from: int, cert_to: int,
                 message: str, params: dict | None = None) -> None:
    with engine.begin() as conn:
        conn.execute(insert(run_host).values(
            run_id=run_id, npm_host_id=npm_host_id, domains=",".join(domains), cert_from=cert_from,
            cert_to=cert_to, status=SKIPPED, nginx_online=None, duration_ms=None, message=message,
            params=_dump(params), at=utcnow()))


def host_result(engine: Engine, row_id: int, status: str, *, nginx_online: bool | None, duration_ms: int | None,
                message: str | None = None, params: dict | None = None) -> None:
    with engine.begin() as conn:
        conn.execute(update(run_host).where(run_host.c.id == row_id).values(
            status=status, nginx_online=nginx_online, duration_ms=duration_ms, message=message,
            params=_dump(params), at=utcnow()))


def mark_reverted(engine: Engine, run_id: int, npm_host_id: int) -> None:
    """A row of a switch run whose host an undo run put back."""
    with engine.begin() as conn:
        conn.execute(update(run_host).where(and_(run_host.c.run_id == run_id, run_host.c.npm_host_id == npm_host_id))
                     .values(status=REVERTED))


def get(conn: Connection, run_id: int) -> Run | None:
    row = conn.execute(select(run).where(run.c.id == run_id)).first()
    return _run(row) if row else None


def hosts_of(conn: Connection, run_id: int) -> list[RunHost]:
    return [_host(r) for r in conn.execute(select(run_host).where(run_host.c.run_id == run_id)
                                           .order_by(run_host.c.id))]


def recent(conn: Connection, limit: int = 100) -> list[Run]:
    return [_run(r) for r in conn.execute(select(run).order_by(run.c.id.desc()).limit(limit))]


def rolled_out(conn: Connection, cert_to: int, limit: int = 5) -> list[Run]:
    """The last runs the roll-out of a certificate made by itself, newest first."""
    return [_run(r) for r in conn.execute(select(run).where(and_(
        run.c.kind == SWITCH, run.c.actor == "", run.c.cert_to == cert_to))
        .order_by(run.c.id.desc()).limit(limit))]


def undos_of(conn: Connection, run_id: int) -> list[Run]:
    return [_run(r) for r in conn.execute(select(run).where(run.c.undo_of == run_id).order_by(run.c.id))]


def latest(conn: Connection) -> Run | None:
    row = conn.execute(select(run).order_by(run.c.id.desc()).limit(1)).first()
    return _run(row) if row else None


def count(conn: Connection) -> int:
    return conn.execute(select(func.count()).select_from(run)).scalar() or 0
