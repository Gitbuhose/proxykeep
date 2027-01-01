# SPDX-License-Identifier: GPL-3.0-or-later
"""Agent targets: the rows, the one-time code of the set-up line, pairing and sign-in.

Pairing: the page shows a line with a one-time code. The agent makes a token, saves it, and
sends both. A valid code binds the token to the target, once. Two cases are no new pairing:

- the code is used up, but the token is already the target's: the answer before was lost;
- the code is valid and the token is already this target's: the line was pasted again, for
  example to update the agent. The keys stay, so a waiting parcel stays usable.

Code and token are random (128 and 256 bits) and stored as SHA-256 only, so guessing needs no
brake, and the look-up by digest gives nothing away by its timing.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, Engine, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from proxykeep import sshpush, sshtargets
from proxykeep.agents import vault as vaults
from proxykeep.certcheck import Problem
from proxykeep.db.tables import agent_delivery, agent_target

MAX_TARGETS = 50
CODE_HOURS = 1
SILENT = timedelta(hours=24)                # an agent asks every five minutes; longer than a night off
SEEN_EVERY = timedelta(seconds=60)          # a sign of life is written at most this often
CODE_RE = re.compile(r"[A-Za-z0-9_-]{22}")          # token_urlsafe(16)
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}")         # token_urlsafe(32)
ACTIVE = agent_target.c.removed_at.is_(None)
LOCK = threading.Lock()                     # name check and write, pairing: one at a time


class Denied(Exception):
    """Unknown code or token. Never says which."""


@dataclass(frozen=True)
class Agent:
    """What an agent says about itself: shown, never trusted."""
    address: str = ""
    hostname: str = ""
    version: str = ""


@dataclass(frozen=True)
class Row:
    id: int
    name: str
    setup: str | None
    push_default: bool
    code_until: datetime | None
    public_key: str | None
    wrapped_key: str | None
    store: str | None
    paired_at: datetime | None
    address: str | None
    hostname: str | None
    version: str | None
    seen_at: datetime | None
    last_not_after: datetime | None
    last_sha256: str | None
    last_at: datetime | None

    @property
    def paired(self) -> bool:
        return self.public_key is not None

    def silent(self, now: datetime) -> bool:
        """Has not asked for so long that somebody should look."""
        return self.paired and self.seen_at is not None and now - self.seen_at > SILENT


def now_utc() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _row(r) -> Row:
    return Row(r.id, r.name, r.setup, bool(r.push_default), _utc(r.code_until), r.public_key, r.wrapped_key, r.store,
               _utc(r.paired_at), r.address, r.hostname, r.version, _utc(r.seen_at), _utc(r.last_not_after),
               r.last_sha256, _utc(r.last_at))


def all_rows(conn: Connection) -> list[Row]:
    return [_row(r) for r in conn.execute(select(agent_target).where(ACTIVE).order_by(agent_target.c.name))]


def get(conn: Connection, target_id: int) -> Row | None:
    r = conn.execute(select(agent_target).where(agent_target.c.id == target_id, ACTIVE)).first()
    return _row(r) if r else None


def any_active(conn: Connection) -> bool:
    return conn.execute(select(agent_target.c.id).where(ACTIVE).limit(1)).first() is not None


# --- names and changes ---------------------------------------------------------------------------

def _taken(conn: Connection, name: str, own_id: int | None) -> bool:
    key = sshtargets.name_key(name)
    rows = conn.execute(select(agent_target.c.id, agent_target.c.name).where(ACTIVE)).all()
    return any(r.id != own_id and sshtargets.name_key(r.name) == key for r in rows)


def check_name(name: str, conn: Connection, own_id: int | None = None) -> tuple[str, list[Problem]]:
    name = sshtargets.clean_name(name)
    if not name:
        return name, [Problem("targets.err.name")]
    if len(name) > sshtargets.MAX_NAME:
        return name, [Problem("targets.err.name_long", {"max": sshtargets.MAX_NAME})]
    if _taken(conn, name, own_id):
        return name, [Problem("targets.err.name_taken", {"name": name})]
    return name, []


def add(engine: Engine, name: str, push_default: bool, setup: str | None = None) -> int | None:
    """None if the name was taken or the limit reached meanwhile."""
    now = now_utc()
    with LOCK, engine.begin() as conn:
        count = conn.execute(select(func.count()).select_from(agent_target).where(ACTIVE)).scalar()
        if count >= MAX_TARGETS or _taken(conn, name, None):
            return None
        return conn.execute(insert(agent_target).values(
            name=name, setup=setup, push_default=push_default, created_at=now,
            updated_at=now)).inserted_primary_key[0]


def edit(engine: Engine, target_id: int, name: str, push_default: bool, setup: str | None) -> bool:
    with LOCK, engine.begin() as conn:
        if _taken(conn, name, target_id):
            return False
        return bool(conn.execute(update(agent_target).where(agent_target.c.id == target_id, ACTIVE).values(
            name=name, push_default=push_default, setup=setup, updated_at=now_utc())).rowcount)


def remove(engine: Engine, target_id: int) -> bool:
    """The token stops working with this; the caller drops what waits (deliver.close_open)."""
    now = now_utc()
    with LOCK, engine.begin() as conn:
        return bool(conn.execute(update(agent_target).where(agent_target.c.id == target_id, ACTIVE).values(
            removed_at=now, updated_at=now, code_sha256=None, code_until=None, token_sha256=None, public_key=None,
            wrapped_key=None)).rowcount)


def record_answer(conn: Connection, target_id: int, delivery_id: int, not_after: datetime, sha256: str,
                  now: datetime) -> None:
    """The last confirmed certificate. An answer that comes late, after a newer delivery was
    confirmed, does not turn it back."""
    newer = select(agent_delivery.c.id).where(agent_delivery.c.target_id == target_id,
                                              agent_delivery.c.id > delivery_id,
                                              agent_delivery.c.color == sshpush.GREEN).exists()
    conn.execute(update(agent_target).where(agent_target.c.id == target_id, ~newer).values(
        last_not_after=not_after, last_sha256=sha256, last_at=now))


# --- code and token ------------------------------------------------------------------------------

def new_code(engine: Engine, target_id: int, now: datetime | None = None) -> str | None:
    """A fresh one-time code; the one before stops working, a paired agent goes on."""
    code = secrets.token_urlsafe(16)
    until = (now or now_utc()) + timedelta(hours=CODE_HOURS)
    with engine.begin() as conn:
        done = conn.execute(update(agent_target).where(agent_target.c.id == target_id, ACTIVE).values(
            code_sha256=_digest(code), code_until=until, updated_at=now_utc())).rowcount
    return code if done else None


def pair(engine: Engine, store: str, code: str, token: str, agent: Agent,
         now: datetime | None = None) -> tuple[Row, bool]:
    """(target, whether it got new keys). With new keys whatever waited for the target can no
    longer be opened: the caller closes it."""
    if not CODE_RE.fullmatch(code) or not TOKEN_RE.fullmatch(token):
        raise Denied
    now, digest = now or now_utc(), _digest(token)
    seen = {"address": agent.address[:64], "hostname": agent.hostname[:64], "version": agent.version[:32],
            "seen_at": now}
    mine = agent_target.c.code_sha256 == _digest(code), agent_target.c.code_until > now, ACTIVE
    with LOCK:
        try:
            with engine.begin() as conn:
                owner = conn.execute(select(agent_target).where(
                    agent_target.c.token_sha256 == digest, agent_target.c.store == store, ACTIVE)).first()
                target = conn.execute(select(agent_target).where(*mine)).first()
                if target is None:
                    if owner is None:
                        raise Denied
                    return _row(owner), False                       # the answer before was lost
                used = {"code_sha256": None, "code_until": None, "updated_at": now, **seen}
                fresh = owner is None
                if owner is not None and owner.id != target.id:
                    raise Denied                                    # one token, one target
                if fresh:
                    public, wrapped = vaults.new_pair(token, target.id)
                    used |= {"token_sha256": digest, "public_key": public, "wrapped_key": wrapped, "store": store,
                             "paired_at": now,              # maybe another machine: it has confirmed nothing yet
                             "last_at": None, "last_not_after": None, "last_sha256": None}
                # the code again in the condition: another process may have used it meanwhile
                if not conn.execute(update(agent_target).where(agent_target.c.id == target.id, *mine)
                                    .values(**used)).rowcount:
                    raise Denied
                return _row(conn.execute(select(agent_target).where(agent_target.c.id == target.id)).first()), fresh
        except IntegrityError:                                      # the token of another ProxyKeep folder
            raise Denied from None


def sign_in(engine: Engine, store: str, token: str, agent: Agent, now: datetime | None = None) -> Row:
    """The target of a token, with its sign of life noted."""
    if not TOKEN_RE.fullmatch(token):
        raise Denied
    now = now or now_utc()
    with engine.connect() as conn:
        r = conn.execute(select(agent_target).where(agent_target.c.token_sha256 == _digest(token),
                                                    agent_target.c.store == store, ACTIVE)).first()
    if r is None:
        raise Denied
    said = {"address": agent.address[:64], "hostname": agent.hostname[:64], "version": agent.version[:32]}
    changed = (r.address, r.hostname, r.version) != tuple(said.values())
    # a clock that was ahead must not silence the sign of life
    if changed or r.seen_at is None or not timedelta(0) <= now - r.seen_at < SEEN_EVERY:
        with engine.begin() as conn:
            conn.execute(update(agent_target).where(agent_target.c.id == r.id, ACTIVE).values(seen_at=now, **said))
    return _row(r)
