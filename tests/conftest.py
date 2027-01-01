# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared fixtures. Every database test runs against SQLite and, if configured, MySQL:

    PROXYKEEP_TEST_MYSQL_URL=mysql+pymysql://user@127.0.0.1:3306/proxykeep_test
    PROXYKEEP_TEST_MYSQL_PASSWORD=...

The MySQL account needs full rights on that database (tables are dropped before each
test). Without the variables the MySQL runs are skipped.
"""

from __future__ import annotations

import os
import sys

import pytest
from sqlalchemy import text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import sshhelp  # noqa: E402 - pytest puts tests/ on sys.path

from proxykeep import config  # noqa: E402
from proxykeep.db.engine import make_engine  # noqa: E402

MYSQL_URL = os.environ.get("PROXYKEEP_TEST_MYSQL_URL")
MYSQL_PASSWORD = os.environ.get("PROXYKEEP_TEST_MYSQL_PASSWORD")
# every table any migration creates, children before parents (foreign keys)
# installs the agent into this machine; the CI asks for it in a job of its own. Left out and not
# skipped: the MySQL job fails on a skipped test
collect_ignore = [] if os.environ.get("PROXYKEEP_TEST_SYSTEMD") == "1" else ["test_agent_systemd.py"]

ALL_TABLES = ("agent_delivery", "agent_target", "acme_rollout", "acme_order", "ssh_push_target", "ssh_push",
              "ssh_target", "change_action", "cert_action", "run_host", "run_lock", "run", "account", "setting",
              "schema_version")
ORIGIN = "http://testserver"


def _drop_all(engine) -> None:
    with engine.begin() as conn:
        for t in ALL_TABLES:
            conn.execute(text(f"DROP TABLE IF EXISTS {t}"))


@pytest.fixture
def testnet_is_public(monkeypatch):
    """The repository may only use documentation addresses; 203.0.113.0/24 (TEST-NET-3)
    stands in for a public address in the DNS comparison."""
    import ipaddress

    from proxykeep import dnscheck

    real = dnscheck.is_public
    net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(dnscheck, "is_public", lambda ip: ipaddress.ip_address(ip) in net or real(ip))


@pytest.fixture(params=["sqlite", "mysql"])
def db(request, tmp_path):
    """(DATABASE_URL, DATABASE_PASSWORD) of an empty database."""
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path}/test.sqlite", None
        return
    if not MYSQL_URL:
        pytest.skip("PROXYKEEP_TEST_MYSQL_URL not set")
    engine = make_engine(MYSQL_URL, MYSQL_PASSWORD)
    _drop_all(engine)
    engine.dispose()
    yield MYSQL_URL, MYSQL_PASSWORD
    engine = make_engine(MYSQL_URL, MYSQL_PASSWORD)
    _drop_all(engine)
    engine.dispose()


@pytest.fixture
def engine(db):
    e = make_engine(*db)
    yield e
    e.dispose()


def make_settings(tmp_path, db, **env) -> config.Settings:
    base = {"DATA_DIR": str(tmp_path), "DATABASE_URL": db[0]}
    if db[1]:
        base["DATABASE_PASSWORD"] = db[1]
    base.update(env)
    return config.load(base)


@pytest.fixture
def settings_factory(tmp_path, db):
    def make(**env):
        return make_settings(tmp_path, db, **env)
    return make


@pytest.fixture
def rec(monkeypatch):
    for name in ("SSH_AUTH_SOCK", "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    r = sshhelp.Receiver()
    yield r
    r.stop()

