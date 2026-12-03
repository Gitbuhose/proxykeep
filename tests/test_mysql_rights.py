# SPDX-License-Identifier: GPL-3.0-or-later
"""With DB_MIGRATE=off the running user needs only SELECT, INSERT, UPDATE (design claim,
checked here). Needs a MySQL test account that may create users:

    PROXYKEEP_TEST_MYSQL_ADMIN=1  (in addition to the variables in conftest.py)
"""

import os
import secrets

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url

from proxykeep import config
from proxykeep.db import migrate
from proxykeep.db.engine import make_engine

from webhelp import login, make_client, setup_account

MYSQL_URL = os.environ.get("PROXYKEEP_TEST_MYSQL_URL")
pytestmark = pytest.mark.skipif(not (MYSQL_URL and os.environ.get("PROXYKEEP_TEST_MYSQL_ADMIN")),
                                reason="needs PROXYKEEP_TEST_MYSQL_URL and PROXYKEEP_TEST_MYSQL_ADMIN")


@pytest.fixture
def limited(tmp_path):
    admin = make_engine(MYSQL_URL, os.environ.get("PROXYKEEP_TEST_MYSQL_PASSWORD"))
    with admin.begin() as conn:
        for t in ("account", "setting", "schema_version"):
            conn.execute(text(f"DROP TABLE IF EXISTS {t}"))
    migrate.migrate(admin)                                      # as admin, like `proxykeep migrate`
    url = make_url(MYSQL_URL)
    db, host = url.database, "%"        # the CI runner reaches the service container via a bridge address
    user, pw = "pk_limited", secrets.token_hex(12)
    with admin.begin() as conn:
        conn.execute(text(f"DROP USER IF EXISTS '{user}'@'{host}'"))
        conn.execute(text(f"CREATE USER '{user}'@'{host}' IDENTIFIED BY '{pw}'"))
        conn.execute(text(f"GRANT SELECT, INSERT, UPDATE ON `{db}`.* TO '{user}'@'{host}'"))
    limited_url = url.set(username=user, password=None).render_as_string(hide_password=False)
    yield limited_url, pw
    with admin.begin() as conn:
        conn.execute(text(f"DROP USER IF EXISTS '{user}'@'{host}'"))
    admin.dispose()


def test_runs_with_select_insert_update(limited, tmp_path):
    url, pw = limited
    s = config.load({"DATA_DIR": str(tmp_path), "DATABASE_URL": url, "DATABASE_PASSWORD": pw, "DB_MIGRATE": "off"})
    c = make_client(s)
    assert setup_account(c).status_code == 303
    c.cookies.clear()
    assert login(c).status_code == 303
    assert c.get("/").status_code == 200


def test_auto_with_current_schema_needs_no_create(limited, tmp_path):
    url, pw = limited
    engine = make_engine(url, pw)
    # schema is current, so auto has nothing to do and must still work
    assert migrate.ensure(engine, "auto") == []
    engine.dispose()
