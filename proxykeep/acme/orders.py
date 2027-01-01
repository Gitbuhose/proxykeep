# SPDX-License-Identifier: GPL-3.0-or-later
"""Orders at the ACME CA (stage 4c), table `acme_order`: the rows and the rules about time.
The work itself is done by proxykeep.acme.worker.

An order runs (new, dns, checking, ready, issuing) until the CA has issued or refused. The
status is for the reader; what happens next follows from the CA's own state of the order and
from `records_at`/`answered_at`, so a restart at any point goes on where it stopped. Then it
is `fetched` (the certificate waits for a click), `uploading`, `uploaded`, `discarded`, or it
ended as `failed` or `stopped`. `next_at` is the one thing the background job looks for; rows
that ended keep one until TXT records and key are gone.

Every change counts `version` up and expects the one it has read (`save`): a person's click and
the background job cannot overwrite each other.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, Engine, and_, insert, select, update
from sqlalchemy.exc import IntegrityError

from proxykeep.db.tables import acme_order, acme_rollout
from proxykeep.runs import _dump, _params, db_now

NEW, DNS, CHECKING, READY, ISSUING = "new", "dns", "checking", "ready", "issuing"
FETCHED, UPLOADING, UPLOADED, DISCARDED = "fetched", "uploading", "uploaded", "discarded"
FAILED, STOPPED = "failed", "stopped"
RUNNING = (NEW, DNS, CHECKING, READY, ISSUING)
RESULT = (FETCHED, UPLOADING, UPLOADED)

GAIN = timedelta(days=7)               # a successor lives at least this much longer ...
LAST_DAYS = timedelta(days=3)          # ... except when the main certificate ends within this time
KEEP_KEY = timedelta(days=7)           # after the upload, for pushing to SSH targets again
# how long an automatic order waits after one that brought no successor
PAUSE = {FAILED: timedelta(days=1)}
PAUSE_ELSE = timedelta(days=3)
CLOCK_SLACK = timedelta(minutes=5)     # a row from so far in the future: the clock was set back
MAX_CERTIFICATE = 60_000               # characters: what a MySQL TEXT column holds


class Gone(RuntimeError):
    """The row is not the one the caller read: somebody else changed it."""


class LockLost(RuntimeError):
    """The background job no longer holds its lock, or the process is about to end."""


@dataclass(frozen=True)
class Order:
    id: int
    names: tuple[str, ...]
    directory: str
    actor: str
    automatic: bool
    status: str
    order_url: str | None
    records: tuple[tuple[str, str], ...]
    records_at: datetime | None
    answered_at: datetime | None
    handed_in_at: datetime | None
    removals: int
    tries: int
    next_at: datetime | None
    error: str | None
    params: dict
    certificate: str | None
    sha256: str | None
    not_after: datetime | None
    npm_cert_id: int | None
    cert_action_id: int | None
    key_until: datetime | None
    started_at: datetime
    updated_at: datetime
    finished_at: datetime | None
    key_gone: bool
    store: str
    version: int

    @property
    def running(self) -> bool:
        return self.status in RUNNING

    @property
    def has_key(self) -> bool:
        """The certificate's key is still under /data/acme (as far as the log knows)."""
        return self.status in (FETCHED, UPLOADED) and not self.key_gone

    @property
    def records_left(self) -> bool:
        """TXT records may be left at the DNS provider and nobody tries to delete them any more."""
        return bool(self.records) and self.next_at is None

    def key_left(self, at: datetime) -> bool:
        """The key should be deleted by now, and that failed several times."""
        return (self.status in (UPLOADED, DISCARDED, FAILED, STOPPED) and not self.key_gone and self.tries >= 5
                and at - (self.key_until or self.finished_at or self.started_at) > timedelta(hours=1))

    def overdue(self, at: datetime, by: timedelta) -> bool:
        """The background job should have looked long ago: the container with the key is off or gone."""
        return self.next_at is not None and at - self.next_at > by


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _naive(value: datetime | None) -> datetime | None:
    return value.astimezone(UTC).replace(tzinfo=None) if value is not None and value.tzinfo is not None else value


def _records(text: str | None) -> tuple[tuple[str, str], ...]:
    try:
        data = json.loads(text) if text else []
        return tuple((str(name), str(value)) for name, value in data)
    except (ValueError, TypeError):
        return ()


def _order(row) -> Order:
    m = dict(row._mapping)
    del m["open_slot"]
    for name in ("records_at", "answered_at", "handed_in_at", "next_at", "not_after", "key_until", "started_at",
                 "updated_at", "finished_at"):
        m[name] = _utc(m[name])
    return Order(**{**m, "names": tuple(n for n in m["names"].split(",") if n), "records": _records(m["records"]),
                    "params": _params(m["params"]), "automatic": bool(m["automatic"]), "key_gone": bool(m["key_gone"])})


def now(conn: Connection) -> datetime:
    return _utc(db_now(conn))


# --- writing -----------------------------------------------------------------------------------

def start(engine: Engine, *, names: tuple[str, ...], directory: str, store: str, actor: str,
          automatic: bool = False, at: datetime | None = None) -> int | None:
    """A new order, or None if one is running (the unique `open_slot` decides, also between
    two containers)."""
    try:
        with engine.begin() as conn:
            at = _naive(at or db_now(conn))
            return conn.execute(insert(acme_order).values(
                open_slot=1, names=",".join(names), directory=directory, actor=actor[:64], automatic=automatic,
                status=NEW, removals=0, tries=0, next_at=at, started_at=at, updated_at=at,
                key_gone=False, store=store, version=0)).inserted_primary_key[0]
    except IntegrityError:
        return None


def save(engine: Engine, order: Order, at: datetime, **values) -> Order:
    """Write `values` if nobody has changed the row since `order` was read; returns the new
    state, raises Gone otherwise. `records` is a tuple of pairs, `params` a dict."""
    new = replace(order, updated_at=at, version=order.version + 1, **values)
    row = {k: _naive(v) if isinstance(v, datetime) else v for k, v in values.items()}
    if "records" in row:
        row["records"] = json.dumps(row["records"], separators=(",", ":")) if row["records"] else None
    if "params" in row:
        row["params"] = _dump(row["params"])
    with engine.begin() as conn:
        done = conn.execute(update(acme_order).where(and_(
            acme_order.c.id == order.id, acme_order.c.version == order.version))
            .values(**row, version=new.version, updated_at=_naive(at), open_slot=1 if new.running else None)).rowcount
    if done != 1:
        raise Gone(f"order {order.id} ({order.status}) was changed by somebody else")
    return new


def end(engine: Engine, order: Order, at: datetime, status: str, **values) -> Order:
    """To a status that needs no CA any more; the background job tidies up at once."""
    return save(engine, order, at, **{"status": status, "next_at": at, "tries": 0,
                                      "finished_at": order.finished_at or at, **values})


# --- reading -----------------------------------------------------------------------------------

def get(conn: Connection, order_id: int) -> Order | None:
    row = conn.execute(select(acme_order).where(acme_order.c.id == order_id)).first()
    return _order(row) if row else None


def running(conn: Connection) -> Order | None:
    row = conn.execute(select(acme_order).where(acme_order.c.open_slot == 1)).first()
    return _order(row) if row else None


def recent(conn: Connection, limit: int = 50) -> list[Order]:
    return [_order(r) for r in conn.execute(select(acme_order).order_by(acme_order.c.id.desc()).limit(limit))]


def due(conn: Connection, at: datetime) -> list[tuple[int, str]]:
    """What a background job must look at now: ids, each with the folder that holds its key."""
    return [(r.id, r.store) for r in conn.execute(
        select(acme_order.c.id, acme_order.c.store).where(acme_order.c.next_at <= _naive(at))
        .order_by(acme_order.c.next_at, acme_order.c.id))]


def with_certificate(conn: Connection) -> list[Order]:
    """Orders whose certificate is there and was not thrown away, newest first."""
    return [_order(r) for r in conn.execute(select(acme_order).where(acme_order.c.status.in_(RESULT))
                                            .order_by(acme_order.c.id.desc()).limit(50))]


def mend_clock(engine: Engine, at: datetime) -> None:
    """Rows written while the clock was ahead: without this nothing would happen with them until
    that time has come. What they wait for is looked at now; a pause begins now."""
    at, late = _naive(at), _naive(at + CLOCK_SLACK)
    with engine.begin() as conn:
        for t, more in ((acme_order, ("records_at", "answered_at", "handed_in_at")), (acme_rollout, ())):
            conn.execute(update(t).where(and_(t.c.updated_at > late, t.c.next_at > at)).values(next_at=at))
            for name in ("started_at", "updated_at", "finished_at", *more):
                conn.execute(update(t).where(t.c[name] > late).values({name: at}))
        conn.execute(update(acme_order).where(acme_order.c.key_until > late + KEEP_KEY)
                     .values(key_until=at + KEEP_KEY))


# --- rules -------------------------------------------------------------------------------------

def is_successor(new: datetime | None, main: datetime | None, at: datetime) -> bool:
    """Does a certificate ending at `new` replace the main one ending at `main`? A re-issue in
    the middle of the period ends a day later at most (measured) and is none; in the last days
    of the main certificate every gain counts."""
    if new is None or new <= at:
        return False
    if main is None:
        return True
    return new - main >= GAIN or (new > main and main - at <= LAST_DAYS)


def pause_until(last: Order | None) -> datetime | None:
    """Until when no automatic order follows this one."""
    if last is None:
        return None
    return (last.finished_at or last.updated_at) + PAUSE.get(last.status, PAUSE_ELSE)
