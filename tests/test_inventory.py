# SPDX-License-Identifier: GPL-3.0-or-later
"""Reading NPM (hosts, certificates, token in memory) and building the inventory."""

import logging
from datetime import UTC, datetime, timedelta

import pytest

from proxykeep import config, dnscheck, inventory
from proxykeep.providers import AUTH, FORBIDDEN, PROTOCOL, ProviderError
from proxykeep.providers.npm import NpmClient, TokenCache, parse_certificate, parse_proxy_host

import scenario
from certgen import leaf, pem
from fakes.npm import SECRET_IN_BODY, FakeNpm

NPM_URL = "http://npm.example.org:81"


def _settings(**env):
    base = {"DATA_DIR": "/tmp", "NPM_URL": NPM_URL, "NPM_USER": "proxykeep@example.org",
            "NPM_PASSWORD": "npm-password-123", "ADGUARD_URL": "http://dns.example.org", "ADGUARD_USER": "admin",
            "ADGUARD_PASSWORD": "adguard-password-1", "DOMAINS": "example.org"}
    base.update(env)
    return config.load(base)


# --- NPM client -------------------------------------------------------------------------

def test_parse_host_keeps_only_what_is_needed():
    f = FakeNpm()
    raw = f.host(3, ["App.Example.org.", " ", 7], cert=26, acl=1, advanced_config="location /x { deny all; }",
                 locations=[{"path": "/a"}], meta={"nginx_online": False, "nginx_err": "secret path /data/x"})
    h = parse_proxy_host(raw)
    assert h.domains == ("app.example.org",)
    assert h.certificate_id == 26 and h.access_list_id == 1 and h.access_list_name == "Internal only"
    assert h.nginx_online is False and h.advanced_config is True and h.locations == 1
    assert "secret path" not in repr(h) and "deny all" not in repr(h)
    assert parse_proxy_host({"id": "x", "certificate_id": -1, "meta": "junk"}).certificate_id == 0


def test_parse_certificate_drops_everything_but_the_public_pems():
    f = FakeNpm()
    raw = f.cert(28, "leaky", pem(leaf()), None, extra_meta={"certificate_key": scenario.KEY_IN_META,
                                                             "dns_provider_credentials": "token=abc"})
    c = parse_certificate(raw)
    assert c.certificate_pem.startswith("-----BEGIN CERTIFICATE-----")
    assert c.chain_pem is None
    assert "SCENARIO-SECRET-KEY" not in repr(c) and "token=abc" not in repr(c)
    assert parse_certificate({"id": 1, "meta": {"certificate": scenario.KEY_IN_META}}).certificate_pem is None


def test_token_is_reused_across_clients():
    f = scenario.npm()
    tokens = TokenCache()
    for _ in range(3):
        with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
            assert len(npm.proxy_hosts()) == 10
            assert len(npm.certificates()) == 6
    assert f.logins == 1


def test_revoked_token_signs_in_once_more():
    f = scenario.npm()
    tokens = TokenCache()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        npm.proxy_hosts()
    f.revoke()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        assert len(npm.proxy_hosts()) == 10
    assert f.logins == 2


def test_fresh_token_that_fails_is_not_retried():
    f = scenario.npm()
    f.fail["/api/nginx/proxy-hosts"] = 401
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=TokenCache()) as npm, \
            pytest.raises(ProviderError) as exc:
        npm.proxy_hosts()
    assert exc.value.kind == AUTH and f.logins == 1


def test_token_cache_lifetime():
    now = [1_000_000.0]
    tc = TokenCache(clock=lambda: now[0])
    key = ("u", "n")
    tc.put(key, "t1", "2099-01-01T00:00:00.000Z")
    now[0] += 3599
    assert tc.get(key) == "t1"
    now[0] += 2
    assert tc.get(key) is None                              # at most an hour
    expires = datetime.fromtimestamp(now[0] + 600, UTC).isoformat().replace("+00:00", "Z")
    tc.put(key, "t2", expires)
    now[0] += 299
    assert tc.get(key) == "t2"
    now[0] += 2
    assert tc.get(key) is None                              # never in the last 5 minutes
    tc.put(key, "t3", "not a date")
    assert tc.get(key) == "t3"
    tc.drop(key, "other")
    assert tc.get(key) == "t3"
    tc.drop(key, "t3")
    assert tc.get(key) is None


@pytest.mark.parametrize(("status", "kind"), [(403, FORBIDDEN), (500, "http")])
def test_npm_errors_carry_no_body(status, kind, caplog):
    caplog.set_level(logging.DEBUG)
    f = scenario.npm()
    f.fail["/api/nginx/certificates"] = status
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport()) as npm, pytest.raises(ProviderError) as exc:
        npm.certificates()
    assert exc.value.kind == kind
    assert SECRET_IN_BODY not in str(exc.value) and SECRET_IN_BODY not in caplog.text


def test_npm_list_that_is_no_list():
    f = FakeNpm()
    f.hosts = {"not": "a list"}
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport()) as npm, pytest.raises(ProviderError) as exc:
        npm.proxy_hosts()
    assert exc.value.kind == PROTOCOL


# --- inventory --------------------------------------------------------------------------

def test_build_from_the_scenario():
    f = scenario.npm()
    hosts = [parse_proxy_host(h) for h in f.hosts]
    views, certs, main = inventory.build(hosts, [parse_certificate(c) for c in f.certs])
    assert main == 26
    assert [c.status for c in certs.values()] == ["expired_unused", "in_use", "in_use", "valid_unused", "unreadable",
                                                  "valid_unused"]
    assert certs[26].hosts == 7 and certs[27].hosts == 1 and certs[26].chain == "ok"
    assert certs[28].chain == "missing"
    by_id = {v.host.id: v for v in views}
    assert by_id[8].uncovered == ("other.example.net",)
    assert by_id[9].cert_unknown and by_id[9].cert is None
    assert by_id[6].cert is None and not by_id[6].cert_unknown
    assert [v.host.domains[0] for v in views] == sorted(v.host.domains[0] for v in views)


def test_main_certificate_ties_go_to_the_later_expiry():
    f = FakeNpm()
    f.cert(1, "a", pem(leaf(days_left=20)))
    f.cert(2, "b", pem(leaf(days_left=80)))
    f.host(1, ["a.example.org"], cert=1)
    f.host(2, ["b.example.org"], cert=2)
    _views, _certs, main = inventory.build([parse_proxy_host(h) for h in f.hosts],
                                           [parse_certificate(c) for c in f.certs])
    assert main == 2
    assert inventory.build([], [parse_certificate(c) for c in f.certs])[2] is None


def test_expired_certificate_in_use():
    f = FakeNpm()
    f.cert(1, "old", pem(leaf(days_left=-1)))
    f.host(1, ["a.example.org"], cert=1)
    views, certs, _ = inventory.build([parse_proxy_host(h) for h in f.hosts], [parse_certificate(c) for c in f.certs])
    assert certs[1].status == "in_use_expired"
    inv = inventory.Inventory(npm_configured=True, dns_configured=False, npm_ok=True, hosts=views, certs=certs,
                              main_cert_id=1)
    assert [x.key for x in inventory.findings(inv, None)] == ["host_cert_expired"]


def test_load_and_findings_of_the_scenario(testnet_is_public):
    f, ag = scenario.npm(), scenario.adguard()
    inv = inventory.load(_settings(), tokens=TokenCache(), npm_transport=f.transport(), dns_transport=ag.transport())
    assert inv.npm_ok and inv.dns_ok and not inv.errors and inv.rewrites_enabled is True
    cmp = dnscheck.compare(inv.proxy_hosts, inv.rewrites, "npm.example.org")
    got = [(x.level, x.key, x.link) for x in inventory.findings(inv, cmp)]
    assert got == [
        ("danger", "nginx_error", "/hosts#f-nginx"),
        ("warn", "host_cert_mismatch", "/hosts#f-cert"),
        ("danger", "dns_open", "/dns#cat-open"),
        ("warn", "dns_orphan", "/dns#cat-orphan"),
        ("warn", "dns_ip_direct", "/dns#cat-ip_direct"),
        ("info", "dns_disabled", "/dns#cat-disabled"),
        ("info", "not_main_cert", "/hosts#f-other"),
        ("info", "newer_cert", "/certificates"),
        ("warn", "expired_unused", "/certificates#f-expired_unused"),
    ]
    newer = [x for x in inventory.findings(inv, cmp) if x.key == "newer_cert"][0]
    assert newer.params["name"] == "example.org_2027b"


def test_one_source_down_the_other_still_loads():
    f, ag = scenario.npm(), scenario.adguard()
    f.fail["/api/nginx/certificates"] = 502
    inv = inventory.load(_settings(), npm_transport=f.transport(), dns_transport=ag.transport())
    assert not inv.npm_ok and inv.dns_ok and len(inv.rewrites) == 13
    assert [(e.system, e.kind, e.status) for e in inv.errors] == [("npm", "http", 502)]
    ag.password = "changed"
    inv = inventory.load(_settings(), npm_transport=scenario.npm().transport(), dns_transport=ag.transport())
    assert inv.npm_ok and not inv.dns_ok and inv.errors[0].system == "adguard"


def test_rewrite_switch_missing_or_off():
    ag = scenario.adguard()
    ag.switch = None
    inv = inventory.load(_settings(), npm_transport=scenario.npm().transport(), dns_transport=ag.transport())
    assert inv.dns_ok and inv.rewrites_enabled is None
    ag.switch = False
    inv = inventory.load(_settings(), npm_transport=scenario.npm().transport(), dns_transport=ag.transport())
    assert inventory.findings(inv, None)[0].key == "rewrites_off"


def test_nothing_configured():
    inv = inventory.load(config.load({"DATA_DIR": "/tmp"}))
    assert not inv.npm_ok and not inv.errors
    assert [x.key for x in inventory.findings(inv, None)] == ["npm_not_configured"]


def test_days_left_is_from_the_certificate_even_if_npm_says_otherwise():
    f = FakeNpm()
    c = leaf(days_left=5)
    raw = f.cert(1, "soon", pem(c))
    raw["expires_on"] = (datetime.now(UTC) + timedelta(days=400)).strftime("%Y-%m-%d %H:%M:%S")
    _v, certs, _ = inventory.build([], [parse_certificate(raw)])
    assert certs[1].info.days_left() in (4, 5)
