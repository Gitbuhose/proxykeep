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
