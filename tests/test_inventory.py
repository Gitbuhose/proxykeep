# SPDX-License-Identifier: GPL-3.0-or-later
"""Reading NPM (hosts, certificates, token in memory) and building the inventory."""

import logging
from datetime import UTC, datetime, timedelta

import pytest

from proxykeep import config, dnscheck, inventory
from proxykeep.providers import AUTH, FORBIDDEN, HTTP, PROTOCOL, ProviderError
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
            assert len(npm.proxy_hosts()) == 11
            assert len(npm.certificates()) == 6
    assert f.logins == 1


def test_revoked_token_signs_in_once_more():
    f = scenario.npm()
    tokens = TokenCache()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        npm.proxy_hosts()
    f.revoke()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        assert len(npm.proxy_hosts()) == 11
    assert f.logins == 2


def test_disabled_account_with_a_cached_token_shows_as_refused_sign_in():
    """NPM answers 400 to the token of a disabled or deleted account; signing in afresh
    turns that into "sign-in refused" instead of "unexpected answer (HTTP 400)"."""
    f = scenario.npm()
    tokens = TokenCache()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        npm.proxy_hosts()
    f.disabled = True
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm, \
            pytest.raises(ProviderError) as exc:
        npm.proxy_hosts()
    assert (exc.value.kind, exc.value.status) == (AUTH, 400)
    assert f.calls.count("GET /api/nginx/proxy-hosts") == 2          # not sent again after the 400
    assert tokens.get((NPM_URL, f.user)) is None                     # the refused token is gone


def test_disabled_account_stays_refused_on_the_same_client():
    """After the fresh sign-in failed, the refused token must not be used again (it would
    show the raw "HTTP 400" on the next request of the same client)."""
    f = scenario.npm()
    tokens = TokenCache()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        npm.proxy_hosts()
    f.disabled = True
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        for _ in range(2):
            with pytest.raises(ProviderError) as exc:
                npm.proxy_hosts()
            assert (exc.value.kind, exc.value.status) == (AUTH, 400)
    assert f.calls.count("GET /api/nginx/proxy-hosts") == 2          # the first page view and the old token


def test_cached_token_dropped_after_500():
    """NPM answers 500 to a token whose signature no longer fits (new keys.json, from its
    source): the cached token goes, the request is not repeated, the next one signs in."""
    f = scenario.npm()
    tokens = TokenCache()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        npm.proxy_hosts()
    f.fail["/api/nginx/proxy-hosts"] = 500
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        with pytest.raises(ProviderError) as exc:
            npm.proxy_hosts()
        assert (exc.value.kind, exc.value.status) == (HTTP, 500)
        assert tokens.get((NPM_URL, f.user)) is None and f.logins == 1
        assert f.calls.count("GET /api/nginx/proxy-hosts") == 2
        del f.fail["/api/nginx/proxy-hosts"]
        assert len(npm.proxy_hosts()) == 11                         # the same client signs in again
    assert f.logins == 2


def test_request_refused_with_400_is_never_sent_twice():
    """A 400 with a working account is NPM refusing the request itself: ProxyKeep signs in
    afresh to tell the two apart, but does not repeat the request (it may be a POST)."""
    f = scenario.npm()
    tokens = TokenCache()
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm:
        npm.proxy_hosts()
    f.create_fail = 400
    with NpmClient(NPM_URL, f.user, f.password, transport=f.transport(), tokens=tokens) as npm, \
            pytest.raises(ProviderError) as exc:
        npm.create_certificate("test")
    assert (exc.value.kind, exc.value.status) == (HTTP, 400)
    assert f.calls.count("POST /api/nginx/certificates") == 1 and f.logins == 2
    assert tokens.get((NPM_URL, f.user)) is not None                 # the fresh token is kept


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
    assert certs[26].hosts == 8 and certs[27].hosts == 1 and certs[26].chain == "ok"
    assert certs[28].chain == "missing"
    by_id = {v.host.id: v for v in views}
    assert by_id[8].uncovered == ("other.example.net",)
    assert by_id[9].cert_unknown and by_id[9].cert is None
    assert by_id[6].cert is None and not by_id[6].cert_unknown
    assert [v.host.domains[0] for v in views] == sorted(v.host.domains[0] for v in views)


def test_main_certificate_ties_go_to_the_later_expiry():
    f = FakeNpm()
    f.cert(1, "a", pem(leaf(days_left=80)))       # the higher id would win a tie on ids alone
    f.cert(2, "b", pem(leaf(days_left=20)))
    f.host(1, ["a.example.org"], cert=1)
    f.host(2, ["b.example.org"], cert=2)
    _views, _certs, main = inventory.build([parse_proxy_host(h) for h in f.hosts],
                                           [parse_certificate(c) for c in f.certs])
    assert main == 1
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
        ("danger", "dns_loop", "/dns#cat-loop"),
        ("warn", "dns_orphan", "/dns#cat-orphan"),
        ("warn", "dns_ip_direct", "/dns#cat-ip_direct"),
        ("info", "dns_disabled", "/dns#cat-disabled"),
        ("info", "not_main_cert", "/hosts#f-other"),
        ("info", "newer_cert", "/switch?from=26&to=30"),
        ("warn", "expired_unused", "/certificates#f-expired_unused"),
    ]
    by_key = {x.key: x for x in inventory.findings(inv, cmp)}
    assert by_key["newer_cert"].params["name"] == "example.org_2027b"
    assert by_key["host_cert_mismatch"].params["count"] == 2      # one domain not covered, one certificate unknown
    assert by_key["nginx_error"].params["count"] == 1
    assert by_key["not_main_cert"].params["count"] == 2
    assert by_key["expired_unused"].params["count"] == 1


def test_one_source_down_the_other_still_loads():
    f, ag = scenario.npm(), scenario.adguard()
    f.fail["/api/nginx/certificates"] = 502
    inv = inventory.load(_settings(), npm_transport=f.transport(), dns_transport=ag.transport())
    assert not inv.npm_ok and inv.dns_ok and len(inv.rewrites) == 15
    assert [(e.system, e.kind, e.status) for e in inv.errors] == [("npm", "http", 502)]
    ag.password = "changed"
    inv = inventory.load(_settings(), npm_transport=scenario.npm().transport(), dns_transport=ag.transport())
    assert inv.npm_ok and not inv.dns_ok and inv.errors[0].system == "adguard"


def test_rewrite_switch_missing_failing_or_off():
    ag = scenario.adguard()
    ag.switch = "error"
    inv = inventory.load(_settings(), npm_transport=scenario.npm().transport(), dns_transport=ag.transport())
    assert inv.dns_ok and inv.rewrites_enabled is None and len(inv.rewrites) == 15 and not inv.errors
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


def test_certificate_field_with_a_key_appended_keeps_only_the_certificate():
    raw = FakeNpm().cert(1, "x", pem(leaf()) + scenario.KEY_IN_META)
    c = parse_certificate(raw)
    assert "PRIVATE KEY" not in c.certificate_pem and "SCENARIO-SECRET-KEY" not in repr(c)
    assert c.certificate_pem.count("BEGIN CERTIFICATE") == 1


def test_lets_encrypt_without_certificate_uses_npm_expiry_marked():
    f = FakeNpm()
    soon = datetime.now(UTC) + timedelta(days=40, hours=1)
    raw = f.cert(5, "app.example.org", None, domains=("app.example.org",))
    raw.update(provider="letsencrypt", expires_on=soon.strftime("%Y-%m-%d %H:%M:%S"),
               meta={"letsencrypt_email": "admin@example.org", "letsencrypt_agree": True, "dns_challenge": False})
    f.host(1, ["app.example.org", "www.example.org"], cert=5)
    views, certs, main = inventory.build([parse_proxy_host(h) for h in f.hosts], [parse_certificate(raw)])
    cv = certs[5]
    assert cv.status == "in_use" and cv.from_npm and cv.chain == "unknown" and cv.days_left() == 40
    assert main == 5 and views[0].uncovered == ("www.example.org",)          # names from NPM's list
    raw["expires_on"] = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    views, certs, _ = inventory.build([parse_proxy_host(h) for h in f.hosts], [parse_certificate(raw)])
    inv = inventory.Inventory(npm_configured=True, dns_configured=False, npm_ok=True, hosts=views, certs=certs,
                              main_cert_id=5)
    assert "host_cert_expired" in [x.key for x in inventory.findings(inv, None)]


def test_unreadable_certificate_in_use_is_a_finding():
    f = FakeNpm()
    f.cert(1, "broken", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
    f.host(1, ["a.example.org"], cert=1)
    views, certs, _ = inventory.build([parse_proxy_host(h) for h in f.hosts], [parse_certificate(c) for c in f.certs])
    assert certs[1].status == "unreadable" and not certs[1].from_npm      # a broken field never falls back
    inv = inventory.Inventory(npm_configured=True, dns_configured=False, npm_ok=True, hosts=views, certs=certs,
                              main_cert_id=1)
    assert [x.key for x in inventory.findings(inv, None)] == ["cert_unreadable_in_use"]


def test_odd_numbers_and_times_from_npm():
    from proxykeep.providers.npm import parse_time
    assert parse_proxy_host({"id": 1e999, "certificate_id": "12"}).id == 0
    assert parse_time("2027-03-03 11:25:09") == datetime(2027, 3, 3, 11, 25, 9, tzinfo=UTC)
    assert parse_time("2027-03-03T11:25:09.000Z") == datetime(2027, 3, 3, 11, 25, 9, tzinfo=UTC)
    assert parse_time("soon") is None and parse_time(None) is None


def test_whatever_breaks_while_reading_one_certificate_stays_with_it(monkeypatch):
    from proxykeep import certs as certs_mod

    def boom(*a):
        raise ValueError("badly encoded issuer")
    monkeypatch.setattr(certs_mod, "chain_state", boom)
    f = scenario.npm()
    _views, certs, main = inventory.build([parse_proxy_host(h) for h in f.hosts],
                                          [parse_certificate(c) for c in f.certs])
    assert {c.status for c in certs.values()} == {"unreadable"} and main == 26     # still the one most hosts use


def test_certificate_without_names_covers_nothing_and_without_anything_has_no_chain():
    f = FakeNpm()
    f.cert(1, "no-san", pem(leaf(names=())))
    raw = f.cert(2, "empty", None)
    raw["expires_on"] = None
    f.host(1, ["a.example.org"], cert=1)
    views, certs, _ = inventory.build([parse_proxy_host(h) for h in f.hosts], [parse_certificate(c) for c in f.certs])
    assert views[0].uncovered == ("a.example.org",)
    assert certs[2].status == "unreadable" and certs[2].chain == "unknown"


def test_fraction_left_of_a_certificate():
    from types import SimpleNamespace
    start = datetime(2026, 1, 1, tzinfo=UTC)
    view = inventory.CertView(npm=None, info=SimpleNamespace(not_before=start), chain="ok", chain_len=1, hosts=1,
                              status="in_use", not_after=start + timedelta(days=100), from_npm=False)
    assert view.fraction_left(start + timedelta(days=25)) == 0.75
    assert view.fraction_left(start - timedelta(days=3)) == 1.0          # not valid yet: the whole ring
    assert view.fraction_left(start + timedelta(days=130)) == 0.0        # expired: an empty ring
    no_dates = inventory.CertView(npm=None, info=None, chain="missing", chain_len=0, hosts=1, status="in_use",
                                  not_after=start, from_npm=True)
    assert no_dates.fraction_left(start) is None                         # NPM's date alone: no ring
    odd = inventory.CertView(npm=None, info=SimpleNamespace(not_before=start), chain="ok", chain_len=1, hosts=1,
                             status="in_use", not_after=start, from_npm=False)
    assert odd.fraction_left(start) is None                              # no length of validity
