# SPDX-License-Identifier: GPL-3.0-or-later
"""Read test against a real NPM (CI job `npm-live`, prepared by setup_npm.py).

Runs as the non-admin user the README recommends. Outside that job the variables are
missing and the whole file is skipped; it is not part of the normal test run (testpaths)."""

from __future__ import annotations

import json
import os
from datetime import datetime

import pytest

from proxykeep import inventory
from proxykeep.providers import FORBIDDEN, ProviderError
from proxykeep.providers.npm import NpmClient, TokenCache, check

URL = os.environ.get("PROXYKEEP_LIVE_NPM_URL")
pytestmark = pytest.mark.skipif(not URL, reason="PROXYKEEP_LIVE_NPM_URL not set (only in the npm-live CI job)")


@pytest.fixture(scope="module")
def expect():
    with open(os.environ["PROXYKEEP_LIVE_EXPECT"], encoding="utf-8") as fh:
        return json.load(fh)


def client(tokens=None):
    return NpmClient(URL, os.environ["PROXYKEEP_LIVE_NPM_USER"], os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"],
                     tokens=tokens)


def test_connection_check_as_the_recommended_user(expect):
    checks = check(URL, os.environ["PROXYKEEP_LIVE_NPM_USER"], os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"])
    assert [(c.name, c.state) for c in checks] == [("reachable", "ok"), ("login", "ok"), ("user", "ok"),
                                                   ("permissions", "ok")]
    assert checks[0].params["version"] == ".".join(str(x) for x in expect["version"])


def test_inventory_from_the_real_npm(expect):
    with client(TokenCache()) as npm:
        npm_certs = npm.certificates()
        hosts = npm.proxy_hosts()
    views, certs, main = inventory.build(hosts, npm_certs)
    assert main == expect["main_id"]
    by_domain = {v.host.domains[0]: v for v in views}
    assert set(by_domain) >= {"app.example.org", "mixed.example.org", "plain.example.org"}
    assert by_domain["mixed.example.org"].host.domains == ("mixed.example.org", "www2.example.org")
    assert by_domain["plain.example.org"].cert is None
    app = by_domain["app.example.org"]
    assert app.cert.npm.id == expect["main_id"] and app.uncovered == ()
    assert app.host.nginx_online is True
    main_cert = certs[expect["main_id"]]
    assert main_cert.info.not_after == datetime.fromisoformat(expect["main_not_after"])
    assert main_cert.info.sha256.replace(":", "") == expect["main_sha256"]
    assert main_cert.info.level == "DV" and main_cert.chain == "ok" and main_cert.status == "in_use"
    assert certs[expect["spare_id"]].status == "valid_unused"
    assert certs[expect["spare_id"]].info.not_after == datetime.fromisoformat(expect["spare_not_after"])


def test_hidden_host_types_are_forbidden_for_this_user():
    """Measured on 2.17.1 with this kind of user; ProxyKeep does not read them."""
    with client() as npm, pytest.raises(ProviderError) as exc:
        npm._get("/api/nginx/redirection-hosts")
    assert exc.value.kind == FORBIDDEN


def test_many_switches_in_a_row(expect):
    """Every PUT reloads NPM's nginx and the next request follows at once, as in a run over
    many hosts. With kept-alive connections this broke now and then ("server disconnected
    without sending a response"). A smoke test against the real NPM, not the guard: the race
    is rare, so thirty rounds would seldom catch a return to keep-alive (that is
    tests/test_providers.py). Ends on the main certificate again."""
    host, rounds, errors = expect["hosts"]["app.example.org"], 30, []
    with client() as npm:
        try:
            for i in range(rounds):
                to = expect["spare_id"] if i % 2 == 0 else expect["main_id"]
                try:
                    npm.set_certificate(host, to)
                    if npm.proxy_host(host).certificate_id != to:
                        errors.append(f"round {i}: not switched")
                except ProviderError as exc:
                    errors.append(f"round {i}: {exc}")
        finally:
            npm.set_certificate(host, expect["main_id"])
    print(f"\nmeasured: {rounds} switches in a row (PUT, then GET at once), errors: {errors or 0}")
    assert errors == []
