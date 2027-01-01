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

import scenario
from conftest import ALL_TABLES
from switchhelp import FakeProbe, trust
from webhelp import login, make_client, setup_account, token

MYSQL_URL = os.environ.get("PROXYKEEP_TEST_MYSQL_URL")
pytestmark = pytest.mark.skipif(not (MYSQL_URL and os.environ.get("PROXYKEEP_TEST_MYSQL_ADMIN")),
                                reason="needs PROXYKEEP_TEST_MYSQL_URL and PROXYKEEP_TEST_MYSQL_ADMIN")


@pytest.fixture
def limited(tmp_path):
    admin = make_engine(MYSQL_URL, os.environ.get("PROXYKEEP_TEST_MYSQL_PASSWORD"))
    with admin.begin() as conn:
        for t in ALL_TABLES:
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


def test_switch_and_undo_with_select_insert_update(limited, tmp_path):
    """Lock, runs, host rows and undo need no DELETE and no DDL."""
    url, pw = limited
    s = config.load({"DATA_DIR": str(tmp_path), "DATABASE_URL": url, "DATABASE_PASSWORD": pw, "DB_MIGRATE": "off",
                     "NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org",
                     "NPM_PASSWORD": "npm-password-123", "DNS_PROVIDER": "none"})
    npm = scenario.npm()
    c = make_client(s, npm_transport=npm.transport(), trust=trust(), spawn=lambda w: w(), probe=FakeProbe(npm),
                    sleep=lambda x: None)
    assert setup_account(c).status_code == 303
    page = c.get("/switch?from=26&to=30").text
    r = c.post("/switch", data={"csrf_token": token(page, "/switch"), "cert_from": "26", "cert_to": "30",
                                "host": ["1", "2"]})
    assert r.status_code == 303
    page = c.get("/runs/1").text
    assert "2 of 2 switched" in page
    r = c.post("/runs/1/undo", data={"csrf_token": token(page, "/runs/1/undo")})
    assert r.status_code == 303 and "2 of 2 switched" in c.get("/runs/2").text
    assert {h["id"]: h["certificate_id"] for h in npm.hosts}[1] == 26


def test_upload_and_delete_with_select_insert_update(limited, tmp_path):
    """The log of uploads and deletions needs no DELETE and no DDL either."""
    from certgen import chain_pem, key_pem, leaf, pem
    url, pw = limited
    s = config.load({"DATA_DIR": str(tmp_path), "DATABASE_URL": url, "DATABASE_PASSWORD": pw, "DB_MIGRATE": "off",
                     "NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org",
                     "NPM_PASSWORD": "npm-password-123", "DNS_PROVIDER": "none"})
    npm = scenario.npm()
    c = make_client(s, npm_transport=npm.transport(), trust=trust())
    assert setup_account(c).status_code == 303
    page = c.get("/certificates").text
    r = c.post("/certificates/upload", data={"csrf_token": token(page, "/certificates/upload"), "name": "",
                                             "certificate": pem(leaf(days_left=150)), "chain": chain_pem(),
                                             "key": key_pem()})
    assert r.status_code == 303 and "&upload=" in r.headers["location"]
    npm.upload_fail = 400                                   # the error path writes too
    page = c.get("/certificates").text
    r = c.post("/certificates/upload", data={"csrf_token": token(page, "/certificates/upload"), "name": "",
                                             "certificate": pem(leaf(days_left=150)), "chain": chain_pem(),
                                             "key": key_pem()})
    assert r.status_code == 502
    page = c.get("/certificates").text
    r = c.post("/certificates/25/delete", data={"csrf_token": token(page, "/certificates/25/delete")})
    assert r.status_code == 303 and npm.deleted == [101, 25]
    assert "Certificate #25 deleted." in c.get(r.headers["location"]).text
    assert c.get("/runs").status_code == 200 and c.get("/").status_code == 200


def test_ssh_targets_with_select_insert_update(limited, tmp_path):
    """Adding, editing and removing a target needs no DELETE either."""
    from sshhelp import asyncssh
    url, pw = limited
    s = config.load({"DATA_DIR": str(tmp_path), "DATABASE_URL": url, "DATABASE_PASSWORD": pw, "DB_MIGRATE": "off",
                     "DNS_PROVIDER": "none"})
    c = make_client(s)
    assert setup_account(c).status_code == 303
    key = " ".join(asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().split()[:2])
    page = c.get("/targets").text
    data = {"csrf_token": token(page, "/targets/new"), "name": "ck", "host": "198.51.100.45", "port": "22",
            "username": "root", "host_key": key, "push_default": "1"}
    assert c.post("/targets/new", data=data).status_code == 303
    page = c.get("/targets/1").text
    assert c.post("/targets/1", data={"csrf_token": token(page, "/targets/1"), "name": "ck2",
                                      "username": "root"}).status_code == 303
    r = c.post("/targets/1/delete", data={"csrf_token": token(page, "/targets/1/delete"), "sure": "1"})
    assert r.status_code == 303 and c.get("/targets/1").status_code == 404


def test_push_to_ssh_targets_with_select_insert_update(limited, tmp_path, rec):
    """Pushing, its log and the recovery after a stop need no DELETE either."""
    import os

    from certgen import chain_pem, key_pem, leaf, pem
    url, pw = limited
    key = tmp_path / "ssh_key"
    key.write_bytes(rec.client.export_private_key())
    os.chmod(key, 0o600)
    env = {"DATA_DIR": str(tmp_path), "DATABASE_URL": url, "DATABASE_PASSWORD": pw, "DB_MIGRATE": "off",
           "DNS_PROVIDER": "none", "SSH_KEY_FILE": str(key)}
    c = make_client(config.load(env), trust=trust(), spawn=lambda w: None)
    assert setup_account(c).status_code == 303
    line = " ".join(rec.host_ed.export_public_key().decode().split()[:2])
    page = c.get("/targets").text
    assert c.post("/targets/new", data={"csrf_token": token(page, "/targets/new"), "name": "ck", "host": "127.0.0.1",
                                        "port": str(rec.port), "username": "root", "host_key": line,
                                        "push_default": "1"}).status_code == 303
    for spawn in (lambda w: None, lambda w: w()):          # one left running (recovered at the next start), one run
        c.app.state.pk.spawn = spawn
        page = c.get("/targets/push").text
        r = c.post("/targets/push", data={"csrf_token": token(page, "/targets/push"), "certificate": pem(leaf()),
                                          "chain": chain_pem(), "key": key_pem(), "ssh_1": "1"})
        assert r.status_code == 303
    make_client(config.load(env), trust=trust())           # recovery at start
    assert "pushes-table" in c.get("/targets").text


def test_agent_targets_with_select_insert_update(limited, tmp_path):
    """Pairing, a delivery to its end, replacing and removing need no DELETE either."""
    import secrets

    from test_agents import NOW, Site, answer_for

    from proxykeep.agents import deliver, targets
    engine = make_engine(*limited)
    site = Site(engine, tmp_path)
    target, token = site.add()
    site.offer(days_left=60)
    [delivery], payload, _ = site.offer()
    assert site.fetch(token).delivery_id == delivery
    assert site.report(token, delivery, 0, answer_for(payload.reveal().encode())).color == "green"
    site.offer()
    code = targets.new_code(engine, target, NOW)
    assert targets.pair(engine, site.store, code, secrets.token_urlsafe(32), targets.Agent(), NOW)[1]
    assert targets.edit(engine, target, "new", False, None) and targets.remove(engine, target)
    deliver.close_open(engine, site.vault, target, deliver.REMOVED)
    deliver.sweep(engine, site.vault, NOW)
    assert site.vault.parcels() == []
    engine.dispose()
