# SPDX-License-Identifier: GPL-3.0-or-later
"""Migrations from empty, repeatable, both folders in step, tables.py matches the schema."""

import re
from importlib import resources

import pytest
from sqlalchemy import inspect

from proxykeep.config import ConfigError
from proxykeep.db import migrate
from proxykeep.db.engine import make_engine
from proxykeep.db.tables import metadata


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
