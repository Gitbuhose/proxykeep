# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH targets for chain and key (stage 3b): the rows, the form and its checks.

A target is name, address, port, user and the pinned host key. The host key is fixed when
the target is added (scanned and confirmed, or pasted) and never changes afterwards: a
target with a new host key, a new address or a new port is removed and added again, so a
changed key is always an error at push time, never a silent update. Name, user, the
receiving command (only for the setup block, see sshsetup.py) and the "ticked at upload"
switch can be edited.

A removed target keeps its row (`removed_at`): the database user needs no DELETE (see
docs/design.md, "Data"). Names are unique among targets not removed; the code checks that
under a lock, so a removed name can be used again.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import Connection, Engine, func, insert, select, update

from proxykeep import sshpush, sshsetup
from proxykeep.certcheck import Problem
from proxykeep.db.tables import ssh_target

MAX_NAME = 64
MAX_TARGETS = 50
DEFAULT_PORT = 22
DEFAULT_USER = "root"
LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ZONE_RE = re.compile(r"[A-Za-z0-9._-]{1,15}")             # an IPv6 zone: an interface name
PORT_RE = re.compile(r"[0-9]{1,5}")
SSH_USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,31}")
ACTIVE = ssh_target.c.removed_at.is_(None)
NAME_LOCK = threading.Lock()          # name check and write in one step


@dataclass(frozen=True)
class Row:
    id: int
    name: str
    host: str
    port: int
    username: str
    host_key: str
    push_default: bool
    last_not_after: datetime | None
    last_sha256: str | None
    last_at: datetime | None
    receiver: str | None = None

    @property
    def fingerprint(self) -> str:
        parsed = sshpush.parse_host_key(self.host_key)
        return parsed[1] if parsed else "?"

    @property
    def key_type(self) -> str:
        return self.host_key.split(" ", 1)[0]

    @property
    def address(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.username}@{host}" + ("" if self.port == DEFAULT_PORT else f":{self.port}")

    def target(self) -> sshpush.Target:
        return sshpush.Target(self.name, self.host, self.port, self.username, self.host_key)


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _row(r) -> Row:
    return Row(r.id, r.name, r.host, r.port, r.username, r.host_key, bool(r.push_default),
               _utc(r.last_not_after), r.last_sha256, _utc(r.last_at), r.receiver)


def all_rows(conn: Connection) -> list[Row]:
    return [_row(r) for r in conn.execute(select(ssh_target).where(ACTIVE).order_by(ssh_target.c.name))]


def get(conn: Connection, target_id: int) -> Row | None:
    r = conn.execute(select(ssh_target).where(ssh_target.c.id == target_id, ACTIVE)).first()
    return _row(r) if r else None


# --- the form ------------------------------------------------------------------------------------

@dataclass
class Form:
    name: str = ""
    host: str = ""
    port: str = str(DEFAULT_PORT)
    username: str = DEFAULT_USER
    host_key: str = ""               # pasted, optional
    push_default: bool = True
    receiver: str = sshsetup.DEFAULT_RECEIVER


@dataclass
class Checked:
    problems: list[Problem] = field(default_factory=list)
    name: str = ""
    host: str = ""
    port: int = DEFAULT_PORT
    username: str = ""
    host_key: str | None = None      # canonical, when pasted
    fingerprint: str | None = None
    receiver: str | None = None

    @property
    def ok(self) -> bool:
        return not self.problems


def clean_name(text: str) -> str:
    text = unicodedata.normalize("NFC", text)
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def name_key(name: str) -> str:
    """Names are compared like this: NFC, case folded – the same on SQLite (whose lower()
    folds ASCII only) and MySQL."""
    return unicodedata.normalize("NFC", name).casefold()


def clean_host(text: str) -> str | None:
    """A host name (also a single label) or an IP address, in lower case (a zone of a
    link-local IPv6 address keeps its case); None if neither."""
    text = text.strip().strip("[]").rstrip(".")
    if not text or len(text) > 253 or not text.isascii():
        return None
    address, percent, zone = text.partition("%")
    address = address.lower()                                # the zone is an interface name: case stays
    if percent and not zone:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        ip = None
    if ip is not None:
        if not zone:
            return ip.compressed
        # a zone only for a link-local IPv6 address, and only an interface name
        return f"{ip.compressed}%{zone}" if ip.version == 6 and ip.is_link_local and ZONE_RE.fullmatch(zone) \
            else None
    if percent:
        return None
    text = address
    labels = text.split(".")
    if all(LABEL_RE.fullmatch(label) for label in labels) and not text.replace(".", "").isdigit():
        return text
    return None


def _taken(conn: Connection, name: str, own_id: int | None) -> bool:
    """Another target not removed has this name (see name_key; compared in Python, at most
    MAX_TARGETS rows)."""
    key = name_key(name)
    rows = conn.execute(select(ssh_target.c.id, ssh_target.c.name).where(ACTIVE)).all()
    return any(r.id != own_id and name_key(r.name) == key for r in rows)


def _count(conn: Connection) -> int:
    return conn.execute(select(func.count()).select_from(ssh_target).where(ACTIVE)).scalar()


def check_name(name: str, conn: Connection, own_id: int | None = None) -> tuple[str, list[Problem]]:
    name = clean_name(name)
    if not name:
        return name, [Problem("targets.err.name")]
    if len(name) > MAX_NAME:
        return name, [Problem("targets.err.name_long", {"max": MAX_NAME})]
    if _taken(conn, name, own_id):
        return name, [Problem("targets.err.name_taken", {"name": name})]
    return name, []


def check_user(text: str) -> tuple[str, list[Problem]]:
    user = text.strip()
    return user, ([] if SSH_USER_RE.fullmatch(user) else [Problem("targets.err.user")])


def check(form: Form, conn: Connection) -> Checked:
    out = Checked()
    out.name, problems = check_name(form.name, conn)
    out.problems += problems
    host = clean_host(form.host)
    if host is None:
        out.problems.append(Problem("targets.err.host"))
    else:
        out.host = host
    raw_port = form.port.strip()
    port = int(raw_port) if PORT_RE.fullmatch(raw_port) else 0
    if not 1 <= port <= 65535:
        out.problems.append(Problem("targets.err.port"))
    else:
        out.port = port
    out.username, problems = check_user(form.username)
    out.problems += problems
    out.receiver, problems = sshsetup.check_receiver(form.receiver)
    out.problems += problems
    if form.host_key.strip():
        parsed = sshpush.parse_host_key(form.host_key)
        if parsed is None:
            out.problems.append(Problem("targets.err.host_key"))
        else:
            out.host_key, out.fingerprint = parsed
    if _count(conn) >= MAX_TARGETS:
        out.problems.append(Problem("targets.err.many", {"max": MAX_TARGETS}))
    return out


# --- changes -------------------------------------------------------------------------------------

def add(engine: Engine, checked: Checked, host_key: str, push_default: bool) -> int | None:
    """Insert a target with its confirmed host key; None if the name was taken or the limit
    reached meanwhile."""
    now = datetime.now(UTC).replace(tzinfo=None)
    with NAME_LOCK, engine.begin() as conn:
        if _taken(conn, checked.name, None) or _count(conn) >= MAX_TARGETS:
            return None
        return conn.execute(insert(ssh_target).values(
            name=checked.name, host=checked.host, port=checked.port, username=checked.username,
            host_key=host_key, push_default=push_default, receiver=checked.receiver,
            created_at=now, updated_at=now)).inserted_primary_key[0]


def edit(engine: Engine, target_id: int, name: str, username: str, push_default: bool,
         receiver: str | None) -> bool:
    """False if another target has the name meanwhile, or the target was removed."""
    now = datetime.now(UTC).replace(tzinfo=None)
    with NAME_LOCK, engine.begin() as conn:
        if _taken(conn, name, target_id):
            return False
        return bool(conn.execute(update(ssh_target).where(ssh_target.c.id == target_id, ACTIVE).values(
            name=name, username=username, push_default=push_default, receiver=receiver, updated_at=now)).rowcount)


def remove(engine: Engine, target_id: int) -> bool:
    now = datetime.now(UTC).replace(tzinfo=None)
    with engine.begin() as conn:
        return bool(conn.execute(update(ssh_target).where(ssh_target.c.id == target_id, ACTIVE).values(
            removed_at=now, updated_at=now)).rowcount)


def record_answer(engine: Engine, target_id: int, not_after: datetime, sha256: str) -> None:
    """The last confirmed certificate of a target (from an `ok`/`unchanged` answer)."""
    now = datetime.now(UTC).replace(tzinfo=None)
    with engine.begin() as conn:
        conn.execute(update(ssh_target).where(ssh_target.c.id == target_id).values(
            last_not_after=not_after.astimezone(UTC).replace(tzinfo=None), last_sha256=sha256, last_at=now))
