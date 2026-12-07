# SPDX-License-Identifier: GPL-3.0-or-later
"""How the real NPM refuses a sign-in or a token (CI job `npm-live`).

Measured here, read from NPM 2.17.1's source before: a refused sign-in is 400 (AuthError),
not 401; the token of a disabled account is refused with 400 as well; more than 10 failed
sign-ins a minute for one address and account answer 429. ProxyKeep shows all of them as
"sign-in refused" or "too many attempts", never as "unexpected answer".

Uses throwaway accounts made with the admin account; the user of the other live tests
only gets two failed sign-ins (of the 10 a minute before NPM slows it down). Failed
sign-ins from this address in the whole job: at most 2 in setup_npm.py and 18 here (429
answers count too), below NPM's 30 a minute per address; the later files have none.
Outside that job the whole file is skipped. NPM's limit needs CI=false in the service
(GitHub hands CI=true to service containers, and NPM then switches the limit off)."""

from __future__ import annotations

import os

import httpx
import pytest

from proxykeep.providers import AUTH, RATE_LIMITED, ProviderError
from proxykeep.providers.npm import NpmClient, TokenCache, check

# Every change to a host reloads NPM's nginx, which drops idle kept-alive connections to the
# admin port (see docs/design.md): one connection per request, as in ProxyKeep.
NO_KEEPALIVE = httpx.Limits(max_keepalive_connections=0)
URL = os.environ.get("PROXYKEEP_LIVE_NPM_URL")
pytestmark = pytest.mark.skipif(not URL, reason="PROXYKEEP_LIVE_NPM_URL not set (only in the npm-live CI job)")

THROWAWAY = "refused-ci@example.org"          # lower case: NPM compares e-mails that way
THROWAWAY_PW = "ci-throwaway-password"
UNKNOWN = "nobody-ci@example.org"
LIMITED = "limited-ci@example.org"            # only the rate limit test signs in with it


@pytest.fixture(scope="module")
def admin():
    with httpx.Client(base_url=URL, timeout=30, trust_env=False, limits=NO_KEEPALIVE) as c:
        r = c.post("/api/tokens", json={"identity": os.environ["PROXYKEEP_LIVE_NPM_ADMIN"],
                                        "secret": os.environ["PROXYKEEP_LIVE_NPM_ADMIN_PASSWORD"]})
        r.raise_for_status()
        c.headers["Authorization"] = f"Bearer {r.json()['token']}"
        yield c


def raw_sign_in(identity: str, secret: str) -> int:
    with httpx.Client(base_url=URL, timeout=30, trust_env=False, limits=NO_KEEPALIVE) as c:
        return c.post("/api/tokens", json={"identity": identity, "secret": secret}).status_code


def refused(user: str, password: str, tokens: TokenCache | None = None) -> ProviderError:
    with NpmClient(URL, user, password, tokens=tokens) as npm, pytest.raises(ProviderError) as exc:
        npm._get("/api/users/me")
    return exc.value


def test_wrong_password_and_unknown_user_are_refused_sign_ins():
    user = os.environ["PROXYKEEP_LIVE_NPM_USER"]
    status = raw_sign_in(user, "not-the-password")
    print(f"measured: wrong password -> HTTP {status}")
    assert status == 400
    checks = check(URL, user, "not-the-password")
    assert [(c.name, c.state) for c in checks] == [("reachable", "ok"), ("login", "fail")]
    assert checks[1].detail == "err.auth" and checks[1].params["status"] == 400
    err = refused(UNKNOWN, "whatever")
    print(f"measured: unknown e-mail -> {err.kind} {err.status}")
    assert (err.kind, err.status) == (AUTH, 400)


def test_account_without_password_then_disabled(admin):
    r = admin.post("/api/users", json={"name": "Refused", "nickname": "refused", "email": THROWAWAY,
                                       "roles": [], "is_disabled": False})
    r.raise_for_status()
    uid = r.json()["id"]
    try:
        status = raw_sign_in(THROWAWAY, THROWAWAY_PW)
        print(f"measured: account created without a password -> HTTP {status}")
        assert status == 400
        admin.put(f"/api/users/{uid}/auth", json={"type": "password", "secret": THROWAWAY_PW}).raise_for_status()

        tokens = TokenCache()
        with NpmClient(URL, THROWAWAY, THROWAWAY_PW, tokens=tokens) as npm:
            npm._get("/api/users/me")                                  # signed in, token cached
        token = tokens.get((URL, THROWAWAY))
        assert token

        admin.put(f"/api/users/{uid}", json={"is_disabled": True}).raise_for_status()
        with httpx.Client(base_url=URL, timeout=30, trust_env=False, limits=NO_KEEPALIVE) as c:
            status = c.get("/api/users/me", headers={"Authorization": f"Bearer {token}"}).status_code
        print(f"measured: token of a disabled account -> HTTP {status}")
        assert status == 400
        print(f"measured: sign-in of a disabled account -> HTTP {raw_sign_in(THROWAWAY, THROWAWAY_PW)}")

        err = refused(THROWAWAY, THROWAWAY_PW, tokens)                 # cached token first, then a fresh sign-in
        assert (err.kind, err.status) == (AUTH, 400)
        assert tokens.get((URL, THROWAWAY)) is None
    finally:
        admin.delete(f"/api/users/{uid}")


def test_too_many_failed_sign_ins():
    """10 failures a minute per address and account; the 11th answer is 429. Only failures
    count, and the per-address limit (30) stays out of reach of this job."""
    statuses = [raw_sign_in(LIMITED, "wrong") for _ in range(10)]
    print(f"measured: ten failed sign-ins -> {sorted(set(statuses))}")
    assert set(statuses) == {400}
    err = refused(LIMITED, "wrong")
    print(f"measured: the next one -> {err.kind} {err.status}")
    assert (err.kind, err.status) == (RATE_LIMITED, 429)
    checks = check(URL, LIMITED, "wrong")
    assert checks[1].detail == "err.rate_limited"
