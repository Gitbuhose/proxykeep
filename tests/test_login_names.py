# SPDX-License-Identifier: GPL-3.0-or-later
"""Name variants reach no account, on SQLite as on MySQL (security review, finding 3)."""

import pytest

from proxykeep.web import auth

from webhelp import ORIGIN, PASSWORD, login, make_client, setup_account, token


@pytest.fixture
def client(settings_factory):
    c = make_client(settings_factory(DNS_PROVIDER="none"))
    assert setup_account(c).status_code == 303
    page = c.get("/")
    c.post("/logout", data={"csrf_token": token(page.text, "/logout")}, headers={"Origin": ORIGIN})
    return c


@pytest.mark.parametrize("variant", ["ádmin", "admín", "ADMIN", "Admin", "ａｄｍｉｎ", "admin."])
def test_variants_with_the_right_password_are_refused(client, variant):
    r = login(client, variant, PASSWORD)
    assert r.status_code == 401
    assert login(client, "admin", PASSWORD).status_code == 303


def test_get_account_compares_exactly(client):
    engine = client.app.state.pk.engine
    with engine.connect() as conn:
        assert auth.get_account(conn, "admin").name == "admin"
        assert auth.get_account(conn, "ADMIN") is None
        assert auth.get_account(conn, "ádmin") is None


def test_other_spelling_of_the_env_admin(client):
    """On MySQL `Admin` and `admin` are one name for the unique index: a clear error instead of a
    traceback at start. SQLite compares exactly and simply has two accounts."""
    engine = client.app.state.pk.engine
    good = auth.hash_password("another-long-password")
    if engine.dialect.name == "mysql":
        with pytest.raises(auth.AuthError, match="an account exists as 'admin'"):
            auth.sync_env_admin(engine, "Admin", good)
    else:
        assert auth.sync_env_admin(engine, "Admin", good) == "created"
    with engine.connect() as conn:
        assert auth.get_account(conn, "admin").name == "admin"


def test_start_names_admin_user_for_another_spelling(settings_factory, monkeypatch, capsys):
    """The start-up message names ADMIN_USER, not ADMIN_PASSWORD_HASH (MySQL); no skip, CI forbids them."""
    import uvicorn

    from proxykeep import cli, config
    settings = settings_factory(DNS_PROVIDER="none")
    mysql = settings.database_url.startswith("mysql")
    setup_account(make_client(settings))
    good = auth.hash_password("another-long-password")
    env_settings = settings_factory(DNS_PROVIDER="none", ADMIN_USER="Admin", ADMIN_PASSWORD_HASH=good)
    monkeypatch.setattr(config, "load", lambda *a, **k: env_settings)
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append(k))     # never serve in a test
    from proxykeep.web import connguard
    raised = []
    monkeypatch.setattr(connguard, "raise_file_limit", lambda: raised.append(1) or (1024, 4096))   # nor change limits
    if mysql:                     # one name for MySQL's unique index: refused with the right variable
        assert cli.main(["serve"]) == cli.EXIT_CONFIG
        assert started == []
        assert "configuration error: ADMIN_USER: an account exists as 'admin'" in capsys.readouterr().err
    else:                         # SQLite compares exactly: a second account, the server starts
        assert cli.main(["serve"]) == 0 and len(started) == 1       # and it runs with the connection limits
        assert raised == [1] and started[0]["ws"] == "none"
        assert issubclass(started[0]["http"], connguard.GuardedProtocol)
        assert uvicorn.importer.import_from_string(started[0]["loop"]) is connguard.new_loop
