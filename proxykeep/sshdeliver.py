# SPDX-License-Identifier: GPL-3.0-or-later
"""Pushing a certificate to SSH targets in the background (stage 3b), and its log.

`start` writes one `ssh_push` row and a `pending` row per target before anything leaves
ProxyKeep; `run` then pushes to the targets one after another, writes each result, and
records an `ok`/`unchanged` answer with the target (`sshtargets.record_answer`) – only if
the SHA-256 it names is the one of the certificate sent; otherwise the result is red. The key
lives only in the Secret handed to `run`, in the memory of that job; nothing of it is
stored, and it is released when the job ends.

A push a process left unfinished (stopped, crashed) is closed by `close_stale` once it is
older than any push of its size can take (`stale_after`) – at the next start and whenever
the log is read; a push whose job runs in this process is never closed that way. Waiting
for that bound, not closing every running push at start, keeps a second container on the
same database from closing a push that is still running there.
Targets not started then are "not delivered"; a target that was in flight is "interrupted"
– its result is unknown, the certificate may have been installed. Both are yellow.

There is no automatic retry: a yellow target needs the files again (form "push to SSH
targets"), and the key is gone once the job ends.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, Engine, func, insert, select, update

from proxykeep import sshpush, sshtargets
from proxykeep.db.tables import ssh_push, ssh_push_target
from proxykeep.secret import Secret

log = logging.getLogger("proxykeep.sshdeliver")

RUNNING, DONE, PENDING = "running", "done", "pending"
_ACTIVE: set[int] = set()       # pushes whose job runs in this process: never closed as stale here
_ACTIVE_LOCK = threading.Lock()
NOT_DELIVERED = "not_delivered"
INTERRUPTED = "interrupted"     # in flight when the process ended: result unknown
MISMATCH = "mismatch"            # ok/unchanged, but for another certificate (SHA-256 of the leaf)


@dataclass(frozen=True)
class Result:
    id: int
    target_id: int
    target_name: str
    address: str
    status: str
    color: str | None
    kind: str | None
    line: str | None
    exit_status: int | None
    finished_at: datetime | None


@dataclass(frozen=True)
class Push:
    id: int
    cert_action_id: int | None
    name: str
    sha256: str
    not_after: datetime
    actor: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    results: tuple[Result, ...] = ()

    @property
    def running(self) -> bool:
        return self.status == RUNNING

    def tally(self, color: str) -> int:
        return sum(1 for r in self.results if r.color == color)


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def start(engine: Engine, *, cert_action_id: int | None, name: str, sha256: str, not_after: datetime, actor: str,
          targets: list[sshtargets.Row]) -> int:
    """The log rows, written before the first connection."""
    now = _now()
    with engine.begin() as conn:
        push_id = conn.execute(insert(ssh_push).values(
            cert_action_id=cert_action_id, name=name[:255], sha256=sha256, not_after=not_after.astimezone(UTC)
            .replace(tzinfo=None), actor=actor[:64], started_at=now, finished_at=None,
            status=RUNNING)).inserted_primary_key[0]
        for t in targets:
            conn.execute(insert(ssh_push_target).values(
                push_id=push_id, target_id=t.id, target_name=t.name, address=t.address[:300], status=PENDING))
    with _ACTIVE_LOCK:
        _ACTIVE.add(push_id)
    return push_id


def run(engine: Engine, push_id: int, payload: Secret, client_key: sshpush.ClientKey,
        push: Callable[[sshpush.Target, sshpush.ClientKey, Secret], sshpush.Outcome] = sshpush.push) -> None:
    """Push to every pending target of the push, one after another. Meant for a worker
    thread; an unexpected error ends the push with the remaining targets not delivered."""
    try:
        with engine.connect() as conn:
            sent = conn.execute(select(ssh_push.c.sha256, ssh_push.c.not_after).where(ssh_push.c.id == push_id)).first()
            sent_sha, sent_not_after = sent.sha256, _utc(sent.not_after)
            rows = conn.execute(select(ssh_push_target).where(ssh_push_target.c.push_id == push_id,
                                                              ssh_push_target.c.status == PENDING)
                                .order_by(ssh_push_target.c.id)).all()
        for row in rows:
            with engine.begin() as conn:
                target = sshtargets.get(conn, row.target_id)
                conn.execute(update(ssh_push_target).where(ssh_push_target.c.id == row.id)
                             .values(status=RUNNING, started_at=_now()))
            if target is None:                                  # removed meanwhile
                _finish_row(engine, row.id, sshpush.YELLOW, NOT_DELIVERED, None, None)
                continue
            try:
                outcome = push(target.target(), client_key, payload)
            except Exception:  # noqa: BLE001 - one target must not stop the others; never the key in a message
                log.exception("push to target %r failed unexpectedly", target.name)
                outcome = sshpush.Outcome(sshpush.YELLOW, "lost")
            if outcome.color == sshpush.GREEN and outcome.sha256 != sent_sha:
                # the target confirms another certificate than the one sent: a person must look
                outcome = sshpush.Outcome(sshpush.RED, MISMATCH, outcome.line, outcome.exit_status)
            _finish_row(engine, row.id, outcome.color, outcome.kind, outcome.line or None, outcome.exit_status)
            if outcome.color == sshpush.GREEN:
                # the SHA-256 is the one sent (checked above), so the expiry is the sent one's
                # too: ProxyKeep's own value, not the receiver's
                sshtargets.record_answer(engine, target.id, sent_not_after, sent_sha)
    finally:
        try:
            _close(engine, push_id)
        finally:
            with _ACTIVE_LOCK:
                _ACTIVE.discard(push_id)


def _finish_row(engine: Engine, row_id: int, color: str, kind: str, line: str | None,
                exit_status: int | None) -> None:
    with engine.begin() as conn:
        conn.execute(update(ssh_push_target).where(ssh_push_target.c.id == row_id).values(
            status=DONE, color=color, kind=kind, line=line[:255] if line else None, exit_status=exit_status,
            finished_at=_now()))


def _close(engine: Engine, push_id: int) -> None:
    """End the push: targets not started are 'not delivered', one in flight 'interrupted'."""
    now = _now()
    with engine.begin() as conn:
        for status, kind in ((PENDING, NOT_DELIVERED), (RUNNING, INTERRUPTED)):
            conn.execute(update(ssh_push_target).where(ssh_push_target.c.push_id == push_id,
                                                       ssh_push_target.c.status == status)
                         .values(status=DONE, color=sshpush.YELLOW, kind=kind, finished_at=now))
        conn.execute(update(ssh_push).where(ssh_push.c.id == push_id, ssh_push.c.status == RUNNING)
                     .values(status=DONE, finished_at=now))


def close_now(engine: Engine, push_id: int) -> None:
    """Close a push whose job never started."""
    with _ACTIVE_LOCK:
        _ACTIVE.discard(push_id)
    _close(engine, push_id)


def stale_after(targets: int) -> timedelta:
    """How long a push of `targets` targets can take at most: per target the whole push
    deadline and the connect budget, plus a margin."""
    return timedelta(seconds=targets * (sshpush.PUSH_DEADLINE + sshpush.CONNECT_BUDGET + sshpush.CONNECT_TIMEOUT)
                     + 60)


def close_stale(engine: Engine, now: datetime | None = None) -> int:
    """Close running pushes older than they can be (the process that ran them ended).
    Pushes whose job runs in this process are never closed here, whatever the clock says."""
    now = now.astimezone(UTC).replace(tzinfo=None) if now is not None and now.tzinfo else (now or _now())
    with _ACTIVE_LOCK:
        mine = set(_ACTIVE)
    closed = 0
    with engine.connect() as conn:
        running = conn.execute(select(ssh_push.c.id, ssh_push.c.started_at).where(ssh_push.c.status == RUNNING)).all()
        sizes = {r.id: conn.execute(select(func.count()).select_from(ssh_push_target)
                                    .where(ssh_push_target.c.push_id == r.id)).scalar() for r in running}
    for r in running:
        if r.id not in mine and now - r.started_at > stale_after(sizes[r.id]):
            _close(engine, r.id)
            closed += 1
    return closed


def _result(r) -> Result:
    return Result(r.id, r.target_id, r.target_name, r.address, r.status, r.color, r.kind, r.line, r.exit_status,
                  _utc(r.finished_at))


def _push(conn: Connection, r) -> Push:
    results = conn.execute(select(ssh_push_target).where(ssh_push_target.c.push_id == r.id)
                           .order_by(ssh_push_target.c.id)).all()
    return Push(r.id, r.cert_action_id, r.name, r.sha256, _utc(r.not_after), r.actor, _utc(r.started_at),
                _utc(r.finished_at), r.status, tuple(_result(x) for x in results))


def get(conn: Connection, push_id: int) -> Push | None:
    r = conn.execute(select(ssh_push).where(ssh_push.c.id == push_id)).first()
    return _push(conn, r) if r else None


def for_upload(conn: Connection, cert_action_id: int) -> Push | None:
    r = conn.execute(select(ssh_push).where(ssh_push.c.cert_action_id == cert_action_id)
                     .order_by(ssh_push.c.id.desc())).first()
    return _push(conn, r) if r else None


def recent(conn: Connection, limit: int = 10) -> list[Push]:
    rows = conn.execute(select(ssh_push).order_by(ssh_push.c.id.desc()).limit(limit)).all()
    return [_push(conn, r) for r in rows]
