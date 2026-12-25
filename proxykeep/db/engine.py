# SPDX-License-Identifier: GPL-3.0-or-later
"""Create the SQLAlchemy engine from DATABASE_URL and DATABASE_PASSWORD."""

from __future__ import annotations

import datetime as dt
import os

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from proxykeep.config import ConfigError

# Seconds, for MySQL. PyMySQL waits without an end for an answer unless it is told a limit,
# so a database host that goes silent (power cut, dropped route: no FIN, no RST) would hold
# the calling thread for good, and with it a web worker or the run lock. The read limit
# lies above InnoDB's default lock wait of 50 s, so a lock wait still ends with the server's
# own error. A value in DATABASE_URL (`?read_timeout=...`) wins.
MYSQL_TIMEOUTS = {"connect_timeout": 10, "read_timeout": 60, "write_timeout": 60}


def utcnow() -> dt.datetime:
    """Current time as naive UTC, the form stored in the database."""
    return dt.datetime.now(dt.UTC).replace(tzinfo=None, microsecond=0)


def make_engine(url: str, password: str | None = None) -> Engine:
    try:
        u = make_url(url)
    except ArgumentError:
        raise ConfigError("DATABASE_URL is not a valid database URL") from None
    backend = u.get_backend_name()

    if backend == "sqlite":
        if u.drivername != "sqlite":
            raise ConfigError("DATABASE_URL: use sqlite:///path/to/file.sqlite")
        if password:
            raise ConfigError("DATABASE_PASSWORD is not used with SQLite; remove it")
        db = u.database or ""
        if not db or db == ":memory:":
            raise ConfigError("DATABASE_URL: SQLite needs a file path, e.g. sqlite:////data/proxykeep.sqlite")
        parent = os.path.dirname(os.path.abspath(db))
        if not os.path.isdir(parent):
            raise ConfigError(f"DATABASE_URL: directory {parent} does not exist")
        engine = create_engine(u, connect_args={"timeout": 15})

        @event.listens_for(engine, "connect")
        def _sqlite_setup(dbapi_conn, _record):  # pragma: no cover - exercised by every test
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=15000")
            cur.close()

        return engine

    if backend == "mysql":
        if u.drivername != "mysql+pymysql":
            raise ConfigError("DATABASE_URL: use mysql+pymysql://user@host:3306/database")
        if u.password and password:
            raise ConfigError("give the database password either in DATABASE_URL or in DATABASE_PASSWORD, not both")
        if password:
            u = u.set(password=password)
        query = dict(u.query)
        query.setdefault("charset", "utf8mb4")
        for name, seconds in MYSQL_TIMEOUTS.items():
            query.setdefault(name, str(seconds))
        u = u.set(query=query)
        return create_engine(
            u,
            pool_pre_ping=True,          # survive a MySQL restart or wait_timeout
            pool_recycle=3600,
            connect_args={"init_command": "SET time_zone = '+00:00'"},
        )

    raise ConfigError("DATABASE_URL: only sqlite:/// and mysql+pymysql:// are supported")
