# SPDX-License-Identifier: GPL-3.0-or-later
"""Migrations from empty, repeatable, both folders in step, tables.py matches the schema."""

import contextlib
import re
import socket
import threading
import time
from importlib import resources

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import OperationalError

from proxykeep.config import ConfigError
from proxykeep.db import migrate
from proxykeep.db.engine import MYSQL_TIMEOUTS, make_engine
from proxykeep.db.tables import metadata

from conftest import MYSQL_PASSWORD, MYSQL_URL, _drop_all


def test_from_empty_and_again(engine):
    assert migrate.status(engine) == (0, migrate.latest(migrate.dialect_folder(engine)))
    applied = migrate.migrate(engine)
    assert applied == list(range(1, migrate.latest(engine.dialect.name) + 1))
    assert migrate.migrate(engine) == []
    have, want = migrate.status(engine)
    assert have == want >= 1


def test_off_refuses_outdated_schema(engine):
    with pytest.raises(migrate.SchemaOutdated):
        migrate.ensure(engine, "off")
    migrate.ensure(engine, "auto")
    assert migrate.ensure(engine, "off") == []


def test_tables_match_migrations(engine):
    migrate.migrate(engine)
    insp = inspect(engine)
    for table in metadata.sorted_tables:
        assert insp.has_table(table.name), table.name
        cols = {c["name"]: c for c in insp.get_columns(table.name)}
        assert set(cols) == {c.name for c in table.columns}, table.name
        for c in table.columns:
            assert cols[c.name]["nullable"] == c.nullable, f"{table.name}.{c.name}"


def test_folders_hold_the_same_numbers():
    names = {d: [m.name for m in migrate.available(d)] for d in ("sqlite", "mysql")}
    assert names["sqlite"] == names["mysql"]


ADDITIVE = re.compile(r"^(CREATE TABLE IF NOT EXISTS|CREATE (UNIQUE )?INDEX|ALTER TABLE \w+ ADD )", re.I)


@pytest.mark.parametrize("dialect", ["sqlite", "mysql"])
def test_migrations_only_add(dialect):
    for mg in migrate.available(dialect):
        for stmt in mg.statements():
            assert ADDITIVE.match(" ".join(stmt.split())), f"{mg.name}: {stmt[:60]}"


@pytest.mark.parametrize("dialect", ["sqlite", "mysql"])
def test_alter_stands_alone(dialect):
    """A file with an ALTER holds nothing else, so it can be re-run after a failure."""
    for mg in migrate.available(dialect):
        stmts = mg.statements()
        if any(s.lstrip().upper().startswith("ALTER") for s in stmts):
            assert len(stmts) == 1, mg.name


def test_parallel_migration_on_sqlite(tmp_path):
    import threading
    url = f"sqlite:///{tmp_path}/race.sqlite"
    errors = []

    def run():
        e = make_engine(url)
        try:
            migrate.migrate(e)
        except Exception as exc:          # pragma: no cover - only on failure
            errors.append(exc)
        finally:
            e.dispose()

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    e = make_engine(url)
    assert migrate.status(e)[0] == migrate.latest("sqlite")
    e.dispose()


def test_alter_that_ran_before_counts_as_applied(engine, monkeypatch):
    """The process died after an ALTER and before the version row: the re-run goes on."""
    migrate.migrate(engine)
    n = migrate.latest(engine.dialect.name) + 1
    extra = migrate.Migration(n, f"{n:04d}_test.sql", "ALTER TABLE setting ADD extra_col INT NULL;")
    real = migrate.available
    monkeypatch.setattr(migrate, "available", lambda d: [*real(d), extra])
    from sqlalchemy import text
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE setting ADD extra_col INT NULL"))    # ran, version row missing
    assert migrate.migrate(engine) == [n]
    with engine.begin() as conn:                                             # clean up for the next test
        conn.execute(text("DELETE FROM schema_version WHERE version = :v"), {"v": n})
        conn.execute(text("ALTER TABLE setting DROP COLUMN extra_col"))


def test_other_errors_still_stop_the_migration(engine, monkeypatch):
    from sqlalchemy.exc import OperationalError
    migrate.migrate(engine)
    n = migrate.latest(engine.dialect.name) + 1
    extra = migrate.Migration(n, f"{n:04d}_test.sql", "ALTER TABLE no_such_table ADD x INT NULL;")
    real = migrate.available
    monkeypatch.setattr(migrate, "available", lambda d: [*real(d), extra])
    with pytest.raises((OperationalError, Exception)):
        migrate.migrate(engine)
    assert migrate.status(engine)[0] == n - 1


def test_every_file_has_spdx_line():
    for d in ("sqlite", "mysql"):
        for entry in (resources.files("proxykeep.db") / "migrations" / d).iterdir():
            if entry.name.endswith(".sql"):
                assert entry.read_text().startswith("-- SPDX-License-Identifier: GPL-3.0-or-later"), entry.name


def test_statement_without_semicolon_is_refused():
    with pytest.raises(migrate.SchemaError):
        migrate.Migration(1, "0001_x.sql", "CREATE TABLE IF NOT EXISTS a (x INT)").statements()


@pytest.mark.parametrize("url,password", [
    ("postgresql://u@h/db", None),
    ("mysql://u@h/db", None),
    ("mysql+pymysql://u:inurl@h/db", "and-here"),
    ("sqlite://", None),
    ("sqlite:////nonexistent-dir/x.sqlite", None),
    ("not a url", None),
])
def test_engine_refuses(url, password, tmp_path):
    with pytest.raises(ConfigError):
        make_engine(url, password)


def test_engine_password_stays_out_of_repr():
    e = make_engine("mysql+pymysql://u@db.example.org/proxykeep", "hidden-db-pw")
    assert "hidden-db-pw" not in repr(e) and "hidden-db-pw" not in str(e.url)
    assert e.url.password == "hidden-db-pw" and e.url.query["charset"] == "utf8mb4"
    assert {k: e.url.query[k] for k in MYSQL_TIMEOUTS} == {"connect_timeout": "10", "read_timeout": "60",
                                                           "write_timeout": "60"}
    e = make_engine("mysql+pymysql://u@db.example.org/proxykeep?read_timeout=7", "hidden-db-pw")
    assert e.url.query["read_timeout"] == "7" and e.url.query["write_timeout"] == "60"      # the URL wins


def test_a_silent_mysql_server_does_not_hold_the_caller(monkeypatch):
    """A host that takes the connection and then says nothing, as after a power cut: the
    call must come back with an error instead of waiting for good."""
    monkeypatch.setitem(MYSQL_TIMEOUTS, "read_timeout", 1)
    held, result = [], []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def accept():
            with contextlib.suppress(OSError):
                while True:
                    held.append(listener.accept()[0])
        threading.Thread(target=accept, daemon=True).start()
        e = make_engine(f"mysql+pymysql://u@127.0.0.1:{listener.getsockname()[1]}/proxykeep", "pw")

        def call():
            try:
                with e.connect():
                    result.append("connected")
            except OperationalError as exc:
                result.append(exc.orig.args[0])
        caller = threading.Thread(target=call, daemon=True)
        caller.start()
        caller.join(10)
        waiting = caller.is_alive()
        listener.shutdown(socket.SHUT_RDWR)
        for s in held:
            s.close()                     # without the limit: lets the caller go, so the test ends
        caller.join(10)
        e.dispose()
    assert not waiting and result == [2013]           # "Lost connection to MySQL server"


def _with(url: str, **query) -> str:
    return url + ("&" if "?" in url else "?") + "&".join(f"{k}={v}" for k, v in query.items())


@pytest.mark.skipif(not MYSQL_URL, reason="PROXYKEEP_TEST_MYSQL_URL not set")
def test_migration_waits_for_the_other_process_in_short_calls(monkeypatch):
    """The lock wait may be longer than the connection's read limit: it must end as "another
    process is migrating", not as a lost connection, and work again once the lock is free.
    (Not through the `db` fixture: its SQLite half would be a skip, which the MySQL job
    in CI takes for a MySQL test that did not run.)"""
    holder = make_engine(MYSQL_URL, MYSQL_PASSWORD)
    _drop_all(holder)
    e = make_engine(_with(MYSQL_URL, read_timeout=3), MYSQL_PASSWORD)
    monkeypatch.setattr(migrate, "LOCK_WAIT", 5)
    monkeypatch.setattr(migrate, "LOCK_SLICE", 1)
    try:
        with holder.connect() as other:
            assert other.execute(text("SELECT GET_LOCK(:n, 0)"), {"n": migrate.LOCK_NAME}).scalar() == 1
            start = time.monotonic()
            with pytest.raises(migrate.SchemaError, match="another process"):
                migrate.migrate(e)
            assert 5 <= time.monotonic() - start < 12
            other.execute(text("SELECT RELEASE_LOCK(:n)"), {"n": migrate.LOCK_NAME})
        assert migrate.migrate(holder) == [m.version for m in migrate.available("mysql")]   # with the usual limits
    finally:
        _drop_all(holder)
        holder.dispose()
        e.dispose()


@pytest.mark.skipif(not MYSQL_URL, reason="PROXYKEEP_TEST_MYSQL_URL not set")
def test_a_migration_cut_by_the_read_limit_shows_its_own_error(monkeypatch):
    """The statement that ran into the limit is the error, not the release of the lock on
    the connection it killed; and the lock is free again once the server has ended that
    session, which it does when the statement is over."""
    slow = migrate.Migration(1, "0001_slow.sql", "SELECT SLEEP(4);")
    monkeypatch.setattr(migrate, "available", lambda dialect: [slow])
    usual = make_engine(MYSQL_URL, MYSQL_PASSWORD)
    _drop_all(usual)
    e = make_engine(_with(MYSQL_URL, read_timeout=1), MYSQL_PASSWORD)
    try:
        with pytest.raises(OperationalError) as caught:
            migrate.migrate(e)
        assert "SLEEP" in str(caught.value.statement) and caught.value.orig.args[0] == 2013
        with usual.connect() as conn:         # the server ends the session when its statement is over
            free = lambda: conn.execute(text("SELECT IS_FREE_LOCK(:n)"), {"n": migrate.LOCK_NAME}).scalar()  # noqa: E731
            deadline = time.monotonic() + 15
            while free() != 1 and time.monotonic() < deadline:
                time.sleep(0.2)
            assert free() == 1
    finally:
        _drop_all(usual)
        usual.dispose()
        e.dispose()
