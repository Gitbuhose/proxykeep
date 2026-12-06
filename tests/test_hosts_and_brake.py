# SPDX-License-Identifier: GPL-3.0-or-later
"""ALLOWED_HOSTS against DNS rebinding (finding 4) and the IPv6 /64 sign-in brake (finding 8)."""

import pytest

from proxykeep import config
from proxykeep.web.app import throttle_address

from webhelp import PASSWORD, make_client, setup_account


def test_allowed_hosts_config():
    assert config.load({}).allowed_hosts == ()
    s = config.load({"ALLOWED_HOSTS": " ProxyKeep.Example.org , *.example.net,[2001:db8::5]"})
    assert s.allowed_hosts == ("proxykeep.example.org", "*.example.net", "2001:db8::5")
    for bad in ("a b", "evil/x", "-x.org", "x.org:8080", "abc.de:8080", "2001:db8::zz"):
        with pytest.raises(config.ConfigError, match="ALLOWED_HOSTS"):
            config.load({"ALLOWED_HOSTS": bad})


def test_foreign_host_names_are_refused(settings_factory):
    c = make_client(settings_factory(DNS_PROVIDER="none", ALLOWED_HOSTS="testserver,proxykeep.example.org"))
    assert c.get("/setup").status_code == 200
    assert c.get("/setup", headers={"Host": "ProxyKeep.Example.org:8080"}).status_code == 200
    r = c.get("/setup", headers={"Host": "evil.example:8080"})
    assert r.status_code == 400
    # the rebinding case from the review: a sign-in through a foreign name never reaches the form
    r = c.post("/login", data={"csrf_token": "x", "name": "admin", "password": PASSWORD},
               headers={"Host": "evil.example:8080", "Origin": "http://evil.example:8080"})
    assert r.status_code == 400
    for local in ("127.0.0.1:8080", "localhost:8080", "[::1]:8080"):
        assert c.get("/healthz", headers={"Host": local}).status_code == 200, local


def test_ipv6_entry_in_allowed_hosts(settings_factory):
    c = make_client(settings_factory(DNS_PROVIDER="none", ALLOWED_HOSTS="testserver,2001:db8::5"))
    assert c.get("/setup", headers={"Host": "[2001:db8::5]:8080"}).status_code == 200
    assert c.get("/setup", headers={"Host": "[2001:db8::6]:8080"}).status_code == 400


def test_without_allowed_hosts_any_name_works(settings_factory):
    c = make_client(settings_factory(DNS_PROVIDER="none"))
    assert c.get("/setup", headers={"Host": "anything.example:8080"}).status_code == 200


@pytest.mark.parametrize(("ip", "key"), [
    ("192.0.2.7", "192.0.2.7"),
    ("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"),
    ("2001:db8:1:2:ffff:ffff:ffff:fffe", "2001:db8:1:2::/64"),
    ("::ffff:192.0.2.7", "192.0.2.7"),
    ("unknown", "unknown"),
])
def test_throttle_address(ip, key):
    assert throttle_address(ip) == key


def test_one_ipv6_net_shares_the_brake(settings_factory):
    c = make_client(settings_factory(DNS_PROVIDER="none"))
    setup_account(c)
    brake = c.app.state.pk.throttle
    for host in range(1, 4):
        brake.attempt(f"ip:{throttle_address(f'2001:db8:1:2::{host}')}")
    assert brake.attempt("ip:" + throttle_address("2001:db8:1:2::99")) > 0      # same /64: already slowed
    assert brake.attempt("ip:" + throttle_address("2001:db8:1:3::1")) == 0      # other /64: fresh


def test_login_route_brakes_by_ipv6_net(settings_factory):
    """Three failures from one /64 slow down a fourth address of the same /64 at the route."""
    from starlette.testclient import TestClient

    from proxykeep.web.app import create_app

    from webhelp import ORIGIN, token

    app = create_app(settings_factory(DNS_PROVIDER="none"))
    first = TestClient(app, base_url=ORIGIN, follow_redirects=False, client=("2001:db8:1:2::1", 50000))
    first.headers["Origin"] = ORIGIN
    setup_account(first)

    def attempt(client):
        page = client.get("/login")
        return client.post("/login", data={"csrf_token": token(page.text, "/login"), "name": "admin",
                                           "password": "wrong-password-123"}).status_code

    def other(ip):
        c = TestClient(app, base_url=ORIGIN, follow_redirects=False, client=(ip, 50000))
        c.headers["Origin"] = ORIGIN
        return c

    for i in range(3):
        assert attempt(other(f"2001:db8:1:2::{i + 10}")) == 401
    assert attempt(other("2001:db8:1:2::99")) == 429          # same /64
    assert attempt(other("2001:db8:1:3::1")) == 401           # other /64: only its own count
