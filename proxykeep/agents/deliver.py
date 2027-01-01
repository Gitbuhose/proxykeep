# SPDX-License-Identifier: GPL-3.0-or-later
"""What waits for which target: one certificate per target at a time, and its log.

`offer` encrypts chain and key for each target and lets them wait; a newer one takes the place
of an older one. The agent asks (`fetch`), gives it to the receiving command on its machine and
reports the command's line and exit code (`report`), which mean the same as over SSH
(sshpush.interpret). Only a green answer that names the certificate sent ends the delivery.
After any other answer, or none, the parcel stays and is handed out again later, so a target
that was off, or a receiver that was broken, needs nobody to send again. It ends at the latest
with the certificate itself.

States: `new` (the parcel is being written), `waiting`, `done`. A `new` one left by a process
that ended is closed by `sweep` at the next start. Every step is an UPDATE that names the state it expects, so
two requests, or a request and the page, cannot both take it.

Kinds besides those of sshpush: not_paired, unwritable (never waited), replaced, reconnected,
removed, expired, lost (the parcel is gone or cannot be opened).
"""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, Engine, func, insert, select, update

from proxykeep import sshpush
from proxykeep.agents import targets
from proxykeep.agents.vault import Vault
from proxykeep.db.tables import agent_delivery, agent_target
from proxykeep.privdir import LOCKED, MISSING, KeyStoreError
from proxykeep.secret import Secret
from proxykeep.sshdeliver import MISMATCH

log = logging.getLogger("proxykeep.agents")

NEW, WAITING, DONE = "new", "waiting", "done"
OPEN = agent_delivery.c.status.in_((NEW, WAITING))
NOT_PAIRED, UNWRITABLE, REPLACED, RECONNECTED, REMOVED, EXPIRED, LOST, WITHDRAWN = (
    "not_paired", "unwritable", "replaced", "reconnected", "removed", "expired", "lost", "withdrawn")
# after the first, second, ... time it was handed out: not again before
AGAIN = (timedelta(minutes=10), timedelta(hours=1), timedelta(hours=6), timedelta(hours=24))
STALE_NEW = timedelta(minutes=10)
UNKNOWN_KEPT = timedelta(days=400)          # longer than a certificate lives


@dataclass(frozen=True)
class Delivery:
    id: int
    target_id: int
    target_name: str
    cert_action_id: int | None
    name: str
    sha256: str
    not_after: datetime
    actor: str
    status: str
    color: str | None
    kind: str | None
    line: str | None
    exit_status: int | None
    tries: int
    next_at: datetime | None
    created_at: datetime
    fetched_at: datetime | None
    answered_at: datetime | None
    finished_at: datetime | None

    @property
    def open(self) -> bool:
        return self.status != DONE


@dataclass(frozen=True)
class Parcel:
    delivery_id: int
    sha256: str
    payload: Secret


def _delivery(r) -> Delivery:
    def utc(value):
        return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value
    return Delivery(r.id, r.target_id, r.target_name, r.cert_action_id, r.name, r.sha256, utc(r.not_after), r.actor,
                    r.status, r.color, r.kind, r.line, r.exit_status, r.tries, utc(r.next_at), utc(r.created_at),
                    utc(r.fetched_at), utc(r.answered_at), utc(r.finished_at))


def recent(conn: Connection, target_id: int | None = None, limit: int = 20) -> list[Delivery]:
    query = select(agent_delivery).order_by(agent_delivery.c.id.desc()).limit(limit)
    if target_id is not None:
        query = query.where(agent_delivery.c.target_id == target_id)
    return [_delivery(r) for r in conn.execute(query)]


def for_certificate(conn: Connection, sha256: str) -> list[Delivery]:
    """The newest delivery of this certificate for each target."""
    newest = select(func.max(agent_delivery.c.id)).where(agent_delivery.c.sha256 == sha256).group_by(
        agent_delivery.c.target_id)
    return [_delivery(r) for r in conn.execute(select(agent_delivery).where(agent_delivery.c.id.in_(newest))
                                               .order_by(agent_delivery.c.target_name))]


def latest(conn: Connection) -> dict[int, Delivery]:
    """The newest delivery of each target."""
    newest = select(func.max(agent_delivery.c.id)).group_by(agent_delivery.c.target_id)
    return {r.target_id: _delivery(r) for r in conn.execute(
        select(agent_delivery).where(agent_delivery.c.id.in_(newest)))}


def for_upload(conn: Connection, cert_action_id: int) -> list[Delivery]:
    return [_delivery(r) for r in conn.execute(select(agent_delivery).where(
        agent_delivery.c.cert_action_id == cert_action_id).order_by(agent_delivery.c.id))]


def _drop(vault: Vault, delivery_id: int) -> None:
    """A parcel that cannot be deleted is no reason to fail: it is encrypted, nothing refers to
    it any more, and the next `sweep` tries again."""
    try:
        vault.drop(delivery_id)
    except KeyStoreError:
        log.warning("the parcel of delivery %d could not be deleted", delivery_id)


def _same(target: targets.Row):
    """Condition: the target is still there and has the keys it had."""
    return select(agent_target.c.id).where(agent_target.c.id == target.id, targets.ACTIVE,
                                           agent_target.c.public_key == target.public_key).exists()


def _close(engine: Engine, vault: Vault, delivery_id: int, kind: str, now: datetime) -> bool:
    with engine.begin() as conn:
        done = conn.execute(update(agent_delivery).where(agent_delivery.c.id == delivery_id, OPEN).values(
            status=DONE, color=sshpush.YELLOW, kind=kind, finished_at=now)).rowcount
    _drop(vault, delivery_id)
    return bool(done)


def close_open(engine: Engine, vault: Vault, target_id: int, kind: str, *, before: int | None = None,
               now: datetime | None = None) -> None:
    """End what waits for a target (removed, paired anew, withdrawn, or a newer delivery than `before`)."""
    query = select(agent_delivery.c.id).where(agent_delivery.c.target_id == target_id, OPEN)
    if before is not None:
        query = query.where(agent_delivery.c.id < before)
    with engine.connect() as conn:
        ids = list(conn.execute(query).scalars())
    for delivery_id in ids:
        _close(engine, vault, delivery_id, kind, now or targets.now_utc())


def offer(engine: Engine, vault: Vault, rows: list[targets.Row], payload: Secret, *, name: str, sha256: str,
          not_after: datetime, actor: str, cert_action_id: int | None = None, now: datetime | None = None) -> list[int]:
    """Let the certificate wait for every target of `rows`; the ids of the log rows. The caller
    has checked the pair (upload.check, sshpush.limits_problem)."""
    now, store, ids = now or targets.now_utc(), None, []
    try:
        store = vault.store_id()
    except KeyStoreError:
        pass                                        # every target is told below
    sweep(engine, vault, now)
    for t in rows:
        kind = None if t.paired and (t.store == store or store is None) else NOT_PAIRED
        if kind is None and store is None:
            kind = UNWRITABLE
        with engine.begin() as conn:
            delivery_id = conn.execute(insert(agent_delivery).values(
                target_id=t.id, target_name=t.name, cert_action_id=cert_action_id, name=name[:255], sha256=sha256,
                not_after=not_after.astimezone(UTC).replace(tzinfo=None), actor=actor[:64],
                status=DONE if kind else NEW, color=sshpush.YELLOW if kind else None, kind=kind, tries=0,
                created_at=now, finished_at=now if kind else None)).inserted_primary_key[0]
        ids.append(delivery_id)
        if kind:
            continue
        try:
            vault.put(t.id, delivery_id, sha256, t.public_key, payload)
        except KeyStoreError:
            _close(engine, vault, delivery_id, UNWRITABLE, now)
            continue
        with engine.begin() as conn:
            # the target as it is now: removed or paired anew meanwhile, nobody can open the parcel
            waits = conn.execute(update(agent_delivery).where(agent_delivery.c.id == delivery_id,
                                                              agent_delivery.c.status == NEW, _same(t))
                                 .values(status=WAITING, next_at=now)).rowcount
        if waits:
            close_open(engine, vault, t.id, REPLACED, before=delivery_id, now=now)
        else:
            _close(engine, vault, delivery_id, RECONNECTED, now)
    return ids


def fetch(engine: Engine, vault: Vault, target: targets.Row, token: str, *, at_once: bool = False,
          now: datetime | None = None) -> Parcel | None:
    """What waits for the target, if its time has come (`at_once`: somebody started the agent by
    hand). `target` comes from targets.sign_in with the same token."""
    now = now or targets.now_utc()
    with engine.connect() as conn:
        r = conn.execute(select(agent_delivery).where(
            agent_delivery.c.target_id == target.id, agent_delivery.c.status == WAITING)
            .order_by(agent_delivery.c.id.desc()).limit(1)).first()
    if r is None:
        return None
    if r.not_after <= now:
        _close(engine, vault, r.id, EXPIRED, now)
        return None
    # a second more: MySQL rounds times to whole seconds
    wait = AGAIN[min(r.tries, len(AGAIN)) - 1] + timedelta(seconds=1) if r.tries else timedelta(0)
    # not by next_at alone: a clock that was ahead must not hold a parcel back for good
    if not at_once and r.next_at is not None and now < r.next_at <= now + wait:
        return None
    try:
        payload = vault.open(target.id, r.id, r.sha256, target.public_key, target.wrapped_key, token)
    except KeyStoreError as exc:
        if exc.code in (MISSING, LOCKED):
            log.warning("the parcel of delivery %d for target %r is %s", r.id, target.name,
                        "gone" if exc.code == MISSING else "not to be opened")
            _close(engine, vault, r.id, LOST, now)
        return None                                 # unreadable right now: the next request tries again
    with engine.begin() as conn:
        # the target as it is now: not removed or paired anew since it signed in
        taken = conn.execute(update(agent_delivery).where(
            agent_delivery.c.id == r.id, agent_delivery.c.status == WAITING, agent_delivery.c.tries == r.tries,
            _same(target))
            .values(tries=r.tries + 1, fetched_at=now, next_at=now + AGAIN[min(r.tries, len(AGAIN) - 1)])).rowcount
    return Parcel(r.id, r.sha256, payload) if taken else None


def report(engine: Engine, vault: Vault, target: targets.Row, delivery_id: int, exit_status: int | None, line: bytes,
           now: datetime | None = None) -> sshpush.Outcome | None:
    """The answer of the receiving command. None: no such delivery was handed to this target, or
    it is over already."""
    now = now or targets.now_utc()
    with engine.connect() as conn:
        r = conn.execute(select(agent_delivery).where(agent_delivery.c.id == delivery_id,
                                                      agent_delivery.c.target_id == target.id)).first()
    # replaced or withdrawn while the command ran: what it says about the target still counts
    over = r is not None and r.kind in (REPLACED, WITHDRAWN)
    if r is None or not r.tries or not (r.status == WAITING or over):
        return None
    outcome = sshpush.interpret(exit_status, line)
    if outcome.color == sshpush.GREEN and outcome.sha256 != r.sha256:
        outcome = sshpush.Outcome(sshpush.RED, MISMATCH, outcome.line, outcome.exit_status)
    green = outcome.color == sshpush.GREEN
    values = {"color": outcome.color, "kind": outcome.kind, "line": outcome.line[:255] or None,
              "exit_status": outcome.exit_status, "answered_at": now}
    if green:
        values |= {"status": DONE, "finished_at": now}
    with engine.begin() as conn:
        booked = conn.execute(update(agent_delivery).where(
            agent_delivery.c.id == r.id, agent_delivery.c.status == WAITING).values(**values)).rowcount
        if green and (booked or over):
            targets.record_answer(conn, target.id, r.id, r.not_after, r.sha256, now)
    if not booked and not over:
        return None                                 # ended while this was looked at
    if green:
        _drop(vault, r.id)
    return outcome


def sweep(engine: Engine, vault: Vault, now: datetime | None = None, *, start: bool = False) -> None:
    """Close what a stopped process left `new`, what has expired, and delete the parcels of
    deliveries that are over. At the start and with every `offer`. At the `start` nobody writes
    a parcel into this folder, so a `new` one for a target of this folder is closed whatever
    its age. A parcel without any row stays: ProxyKeep may have been started once with another
    database."""
    now = now or targets.now_utc()
    try:
        here = vault.parcels()
    except OSError:
        here = []
    with engine.connect() as conn:
        rows = conn.execute(select(agent_delivery.c.id, agent_delivery.c.status, agent_delivery.c.created_at,
                                   agent_delivery.c.not_after, agent_target.c.store)
                            .join(agent_target, agent_target.c.id == agent_delivery.c.target_id).where(OPEN)).all()
    store = None
    if start and any(r.status == NEW for r in rows):
        with contextlib.suppress(KeyStoreError):
            store = vault.store_id()
    still = set()
    for r in rows:
        if r.not_after <= now:
            _close(engine, vault, r.id, EXPIRED, now)
        elif r.status == NEW and (abs(now - r.created_at) > STALE_NEW      # also one from "the future"
                                  or start and r.store == store):
            _close(engine, vault, r.id, LOST, now)
        else:
            still.add(r.id)
    for delivery_id in here:
        if delivery_id in still:
            continue
        with engine.connect() as conn:              # read again: it may have come after the look above
            status = conn.execute(select(agent_delivery.c.status)
                                  .where(agent_delivery.c.id == delivery_id)).scalar()
        if status == DONE or status is None and vault.age(delivery_id) > UNKNOWN_KEPT:
            _drop(vault, delivery_id)
