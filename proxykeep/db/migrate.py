# SPDX-License-Identifier: GPL-3.0-or-later
"""Numbered SQL migrations, one folder per database, only adding.

    migrations/sqlite/0001_initial.sql
    migrations/mysql/0001_initial.sql

Both folders hold the same numbers. Each file is a list of statements separated by a
semicolon at the end of a line; lines starting with `--` are comments. After a file has
run, its number goes into `schema_version`.

DB_MIGRATE=auto applies missing migrations at start-up (the database user needs CREATE,
ALTER and INDEX). DB_MIGRATE=off only checks: if the schema is older than the code, the
application refuses to start, and someone with an admin account runs
`proxykeep migrate`. The running user then needs nothing but SELECT, INSERT, UPDATE.

A schema newer than the code is accepted with a warning: migrations only add, so older
code still finds everything it knows.

DDL is not transactional (MySQL commits it at once, SQLite runs it outside a
transaction), and MySQL 8.0 has no `ADD COLUMN IF NOT EXISTS`. So a file holds either
only `CREATE ... IF NOT EXISTS` statements (safe to repeat) or exactly one `ALTER TABLE
... ADD` statement; a file that failed half-way can then simply run again.
tests/test_migrate.py enforces this. Two processes never migrate at once: MySQL uses
GET_LOCK, SQLite an flock on `<database file>.migrate-lock`. On MySQL the wait for the
other process is asked in short calls, each far below the connection's read limit
(db/engine.py), which would otherwise cut the wait off as a lost connection.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources

from sqlalchemy import Connection, Engine, func, insert, inspect, select, text
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from proxykeep.db.engine import utcnow
from proxykeep.db.tables import schema_version

log = logging.getLogger(__name__)
FILE_RE = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
LOCK_NAME = "proxykeep_migrate"
LOCK_WAIT = 60       # seconds in all for another process's migration
LOCK_SLICE = 2       # seconds one GET_LOCK call waits


class SchemaError(RuntimeError):
    pass


class SchemaOutdated(SchemaError):
    pass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str

    def statements(self) -> list[str]:
        lines = [ln for ln in self.sql.splitlines() if not ln.lstrip().startswith("--")]
        out, buf = [], []
        for ln in lines:
            buf.append(ln)
            if ln.rstrip().endswith(";"):
                stmt = "\n".join(buf).strip().rstrip(";").strip()
                if stmt:
                    out.append(stmt)
                buf = []
        rest = "\n".join(buf).strip()
        if rest:
            raise SchemaError(f"{self.name}: last statement does not end with a semicolon")
        return out


def dialect_folder(engine_or_conn) -> str:
    name = engine_or_conn.dialect.name
    if name not in ("sqlite", "mysql"):
        raise SchemaError(f"unsupported database {name}")
    return name


def available(dialect: str) -> list[Migration]:
    folder = resources.files("proxykeep.db") / "migrations" / dialect
    found = []
    for entry in folder.iterdir():
        m = FILE_RE.match(entry.name)
        if m:
            found.append(Migration(int(m.group(1)), entry.name, entry.read_text(encoding="utf-8")))
    found.sort(key=lambda mg: mg.version)
    numbers = [mg.version for mg in found]
    if numbers != list(range(1, len(numbers) + 1)):
        raise SchemaError(f"migrations/{dialect}: numbers must run 1, 2, 3 ... without gaps")
    return found


def latest(dialect: str) -> int:
    migrations = available(dialect)
    return migrations[-1].version if migrations else 0


def current_version(conn: Connection) -> int:
    if not inspect(conn).has_table("schema_version"):
        return 0
    return conn.execute(select(func.max(schema_version.c.version))).scalar() or 0


def status(engine: Engine) -> tuple[int, int]:
    """(version in the database, newest version this code knows)."""
    with engine.connect() as conn:
        return current_version(conn), latest(dialect_folder(conn))


@contextmanager
def _sqlite_lock(engine: Engine) -> Iterator[None]:
    if engine.dialect.name != "sqlite":
        yield
        return
    import fcntl  # POSIX only; imported here so the module loads elsewhere too

    path = f"{engine.url.database}.migrate-lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _mysql_lock(conn: Connection) -> None:
    """Take the migration lock or raise after LOCK_WAIT seconds."""
    deadline = time.monotonic() + LOCK_WAIT
    while True:
        got = conn.execute(text("SELECT GET_LOCK(:n, :s)"), {"n": LOCK_NAME, "s": LOCK_SLICE}).scalar()
        if got == 1:
            return
        if got != 0 or time.monotonic() >= deadline:        # NULL: an error, not "taken"
            raise SchemaError("another process is migrating the database; try again later")


def _already_added(exc: OperationalError) -> bool:
    """MySQL error 1060 / SQLite 'duplicate column name': an ALTER ... ADD that ran before."""
    orig = exc.orig
    code = orig.args[0] if orig is not None and orig.args else None
    return code == 1060 or "duplicate column name" in str(orig).lower()


def migrate(engine: Engine) -> list[int]:
    """Apply every missing migration; returns the numbers applied."""
    dialect = dialect_folder(engine)
    applied: list[int] = []
    with _sqlite_lock(engine), engine.connect() as conn:
        if dialect == "mysql":
            _mysql_lock(conn)
        try:
            have = current_version(conn)
            conn.commit()
            for mg in available(dialect):
                if mg.version <= have:
                    continue
                for stmt in mg.statements():
                    try:
                        conn.exec_driver_sql(stmt)
                    except OperationalError as exc:
                        if not _already_added(exc):
                            raise
                        # the process died after this ALTER and before the version row
                        log.warning("%s: column exists already, counting the migration as applied", mg.name)
                        conn.rollback()
                conn.execute(insert(schema_version).values(version=mg.version, applied_at=utcnow()))
                conn.commit()
                applied.append(mg.version)
                log.info("database migration %s applied", mg.name)
        finally:
            if dialect == "mysql":
                # a connection that died on the way (the read limit, a restart) has lost the
                # lock with its session; the error that ended it must not be hidden by this one
                with contextlib.suppress(SQLAlchemyError):
                    conn.execute(text("SELECT RELEASE_LOCK(:n)"), {"n": LOCK_NAME})
                    conn.commit()
    return applied


def ensure(engine: Engine, mode: str) -> list[int]:
    """Start-up check: migrate (auto) or refuse an outdated schema (off)."""
    if mode == "auto":
        applied = migrate(engine)
    elif mode == "off":
        applied = []
    else:
        raise SchemaError(f"unknown DB_MIGRATE mode {mode!r}")
    have, want = status(engine)
    if have < want:
        raise SchemaOutdated(f"database schema is version {have}, this version of ProxyKeep needs {want}; "
                             f"run 'proxykeep migrate' with an account that may create tables")
    if have > want:
        log.warning("database schema version %d is newer than this ProxyKeep knows (%d); continuing, "
                    "migrations only add", have, want)
    return applied
