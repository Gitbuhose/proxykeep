# SPDX-License-Identifier: GPL-3.0-or-later
"""The read-only pages against SQLite and MySQL: overview, proxy hosts, certificates, DNS
comparison. Nothing secret reaches a page; a missing source does not break a page."""

import logging
import re
from datetime import UTC, datetime, timedelta

import pytest

from proxykeep.resolver import Resolver

import scenario
from fakes.npm import SECRET_IN_BODY, TOKEN
from webhelp import make_client, setup_account

PAGES = ("/", "/hosts", "/certificates", "/dns", "/connection")
NPM_PASSWORD = "npm-password-123"
AG_PASSWORD = "adguard-password-1"


def _env(**kw):
    env = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org", "NPM_PASSWORD": NPM_PASSWORD,
           "ADGUARD_URL": "http://dns.example.org", "ADGUARD_USER": "admin", "ADGUARD_PASSWORD": AG_PASSWORD,
           "DOMAINS": "example.org"}
    env.update(kw)
    return env


@pytest.fixture
def site(settings_factory, testnet_is_public):
    npm, ag = scenario.npm(), scenario.adguard()
    lookups = []
    resolver = Resolver(lambda n: lookups.append(n) or scenario.RESOLVED.get(n, ()), sleep=lambda s: None)
    c = make_client(settings_factory(**_env()), npm_transport=npm.transport(), dns_transport=ag.transport(),
                    resolver=resolver)
    setup_account(c)
    return c, npm, ag, lookups


def tags_of(html: str, text: str) -> str:
    """data-pk-tags of the table row that contains text."""
    for row in re.findall(r"<tr data-pk-tags=\"([^\"]*)\"[^>]*>(.*?)</tr>", html, re.S):
        if text in row[1]:
            return row[0]
    raise AssertionError(f"no row with {text}")


@pytest.mark.parametrize("page", PAGES[1:])
def test_pages_need_sign_in(settings_factory, page):
    c = make_client(settings_factory())
    setup_account(c)
    c.cookies.clear()
    assert c.get(page).headers["location"] == "/login"


def test_overview(site):
    c, npm, _, _ = site
    html = c.get("/").text
    assert "example.org_H2_2026" in html and "8 of 11 proxy hosts" in html
    assert "1 proxy host(s) with an nginx error in NPM" in html
    assert 'href="/dns#cat-orphan"' in html
    assert "Newer certificate ready: example.org_2027b" in html
    assert '<div class="pk-figure">15</div>' in html                   # rewrites
    c.cookies.set("pk_lang", "de")
    html = c.get("/").text
    assert "8 von 11 Proxy Hosts" in html and "Aufräumen und Auffälligkeiten" in html
    assert re.search(r"gültig bis \d\d\.\d\d\.\d{4}", html)


def test_hosts(site):
    c, _, _, _ = site
    html = c.get("/hosts").text
    assert html.count("<tr data-pk-tags=") == 11
    assert "off.example.org" in html and "Off.Example.org" not in html
    assert set(tags_of(html, "broken.example.org").split()) == {"nginx", "warn"}
    assert set(tags_of(html, "other.example.net").split()) == {"cert", "warn"}
    assert set(tags_of(html, "hidden.example.org").split()) == {"cert", "other", "warn"}
    assert set(tags_of(html, "public.example.org").split()) == {"noacl", "norewrite"}
    assert set(tags_of(html, "off.example.org").split()) == {"nocert", "noacl", "off"}   # disabled rewrite: a note
    assert set(tags_of(html, "new.example.org").split()) == {"other"}
    assert set(tags_of(html, "app.example.org").split()) == set()
    assert "certificate #99 not visible" in html
    assert "http://192.0.2.20:8080" in html


def test_certificates(site):
    c, _, _, _ = site
    html = c.get("/certificates").text
    assert tags_of(html, "example.org_2025") == "expired_unused"
    assert tags_of(html, "example.org_H2_2026") == "in_use"
    assert tags_of(html, "broken") == "unreadable"
    assert "fits (1)" in html and "ProxyKeep Tests · Test DV CA R1" in html and "DV · RSA 2048" in html


def test_dns(site):
    c, _, _, lookups = site
    html = c.get("/dns").text
    for domain, cat in scenario.EXPECTED.items():
        assert cat in tags_of(html, f">{domain}<").split(), domain
    assert "differs" in tags_of(html, ">www.example.org<").split()
    assert "NPM: npm.example.org → 192.0.2.10" in html
    assert "203.0.113.5" in html
    n = len(lookups)
    assert lookups[0] == "npm.example.org"                       # NPM's address first
    c.get("/dns")
    assert len(lookups) == n                                     # from the cache
    assert c.get("/dns?fresh=junk").status_code == 200
    assert len(lookups) == n                                     # only fresh=1 clears
    r = c.get("/dns?fresh=1")
    assert r.status_code == 303 and r.headers["location"] == "/dns"
    assert len(lookups) == n                                     # the redirect itself resolves nothing
    c.get("/dns")
    assert len(lookups) == 2 * n


def test_overview_and_hosts_do_not_resolve(site):
    c, _, _, lookups = site
    c.get("/")
    c.get("/hosts")
    assert lookups == []
    assert 'title="No rewrite – public (WAN address) or missing' in c.get("/hosts").text
    c.get("/dns")                                                # fills the cache ...
    n = len(lookups)
    html = c.get("/hosts").text                                  # ... which hosts and overview then use
    assert len(lookups) == n
    row = re.search(r"public\.example\.org <span[^>]*>([^<]*)</span>", html)
    assert row and row.group(1) == "public"
    assert "1× no rewrite and no public address" in c.get("/").text


def test_one_npm_sign_in_for_many_page_views(site):
    c, npm, _, _ = site
    for page in PAGES:
        c.get(page)
    c.get("/")
    assert npm.logins == 1


def test_nothing_secret_reaches_a_page(site, caplog):
    caplog.set_level(logging.DEBUG)
    c, npm, _, _ = site
    npm.fail["/api/nginx/proxy-hosts"] = 500
    texts = [c.get(p).text for p in PAGES]
    npm.fail.clear()
    texts += [c.get(p).text for p in PAGES]
    for secret in (TOKEN, scenario.KEY_IN_META, "SCENARIO-SECRET-KEY", SECRET_IN_BODY, NPM_PASSWORD, AG_PASSWORD):
        assert all(secret not in t for t in texts), secret
        assert secret not in caplog.text, secret


def test_overview_in_each_theme(site):
    c, npm, _, _ = site
    html = c.get("/").text                                     # blueprint: the path of a request
    assert 'id="pk-path-title">Path of a request' in html and "No targets set up." in html
    assert "domain(s) in NPM" in html and "pk-ring" not in html and "pk-band" not in html
    c.cookies.set("pk_theme", "vault")                         # vault: the certificate as a ring
    html = c.get("/").text
    ring = re.search(r'stroke-dasharray="(\d+\.\d) 264"', html)
    assert ring and 118.5 < float(ring.group(1)) < 120.5         # 90 of 199 days left
    assert "pk-path" not in html and "pk-band" not in html
    c.cookies.set("pk_theme", "stamp")                         # stamp: the most urgent finding as a band
    html = c.get("/").text
    band = re.search(r'<a class="pk-band mb-4" href="([^"]+)">\s*<span class="pk-band-level">urgent</span>\s*'
                     r'<span class="pk-band-text">([^<]+)</span>', html)
    assert band and band.group(1) == "/hosts#f-nginx" and "nginx error" in band.group(2)
    assert "pk-ring" not in html and "pk-path" not in html
    for h in npm.hosts:                                        # without it: the first urgent one, not the first
        if h["id"] == 7:
            h["meta"]["nginx_online"] = True
    html = c.get("/").text
    assert '<a class="pk-band mb-4" href="/dns#cat-loop">' in html


def test_overview_counts_targets_like_the_targets_page(site):
    from proxykeep import certs, sshtargets
    c, npm, _, _ = site
    main = certs.read(next(x for x in npm.certs if x["id"] == 26)["meta"]["certificate"])
    engine = c.app.state.pk.engine
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    ids = {}
    for name in ("same", "newer", "older", "never"):
        ids[name] = sshtargets.add(engine, sshtargets.Checked(name=name, host="192.0.2.30", username="root"), key, True)
    sshtargets.record_answer(engine, ids["same"], main.not_after, "a" * 64)
    sshtargets.record_answer(engine, ids["newer"], main.not_after + timedelta(days=30), "b" * 64)
    sshtargets.record_answer(engine, ids["older"], main.not_after - timedelta(days=1), "c" * 64)
    html = c.get("/").text
    assert "2 of 4 have the current certificate" in html                 # same and newer
    assert '<div class="pk-figure">4</div>' in html
    older = re.findall(r'data-pk-older="(\d+)"', c.get("/targets").text)
    assert sorted(older) == sorted([str(ids["older"]), str(ids["never"])])   # the other two


def test_overview_with_an_expired_main_certificate(settings_factory):
    from certgen import leaf, pem
    from fakes.npm import FakeNpm
    npm = FakeNpm()
    npm.cert(5, "old", pem(leaf(("app.example.org",), days_left=-3)), domains=("app.example.org",))
    npm.host(1, ["app.example.org"], cert=5)
    c = make_client(settings_factory(**_env(DNS_PROVIDER="none")), npm_transport=npm.transport())
    setup_account(c)
    for theme in ("blueprint", "vault", "stamp"):
        c.cookies.set("pk_theme", theme)
        html = c.get("/").text
        assert '<div class="pk-figure pk-figure-word pk-txt-danger">expired</div>' in html, theme
        assert "pk-ring-fg" not in html, theme                              # an empty ring, no stroke


def test_path_names_an_unreadable_main_certificate(settings_factory):
    from fakes.npm import FakeNpm
    npm = FakeNpm()
    npm.cert(1, "broken", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", domains=("app.example.org",))
    npm.host(1, ["app.example.org"], cert=1)
    c = make_client(settings_factory(**_env(DNS_PROVIDER="none")), npm_transport=npm.transport())
    setup_account(c)
    html = c.get("/").text
    assert 'pk-node-s">broken: certificate cannot be read' in html and "No certificate in use" not in html


def test_npm_down_the_pages_still_work(site):
    c, npm, _, _ = site
    npm.fail["/api/nginx/certificates"] = 502
    for page in PAGES:
        r = c.get(page)
        assert r.status_code == 200, page
    html = c.get("/").text
    assert "NPM: Unexpected answer (HTTP 502)" in html
    assert '<div class="pk-figure">15</div>' not in html
    assert "NPM not reachable or not configured." in html


def test_dns_down(site):
    c, _, ag, _ = site
    ag.password = "changed"
    html = c.get("/dns").text
    assert "DNS: Sign-in refused" in html
    assert "Needs NPM and the DNS provider." in c.get("/").text
    assert "DNS findings appear" in c.get("/hosts").text


def test_without_dns_provider(settings_factory):
    npm = scenario.npm()
    c = make_client(settings_factory(**_env(DNS_PROVIDER="none")), npm_transport=npm.transport())
    setup_account(c)
    assert "DNS provider switched off" in c.get("/dns").text
    assert "DNS provider switched off" in c.get("/").text
    assert c.get("/hosts").text.count("<tr data-pk-tags=") == 11


def test_nothing_configured(settings_factory):
    c = make_client(settings_factory())
    setup_account(c)
    assert "NPM is not configured" in c.get("/").text
    assert "NPM is not configured" in c.get("/hosts").text
    assert "needs NPM and the DNS provider" in c.get("/dns").text


def test_a_certificate_cryptography_cannot_handle_does_not_break_the_pages(site, monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm

    from proxykeep import certs
    c, _, _, _ = site
    real = certs.info

    def picky(cert):                                  # only example.org_2027b lives longer than 170 days
        if cert.not_valid_after_utc - datetime.now(UTC) > timedelta(days=170):
            raise UnsupportedAlgorithm("unknown curve")
        return real(cert)

    monkeypatch.setattr(certs, "info", picky)
    for page in PAGES:
        assert c.get(page).status_code == 200, page
    assert tags_of(c.get("/certificates").text, "example.org_2027b") == "unreadable"


def test_lets_encrypt_certificate_shows_npm_expiry(settings_factory):
    from fakes.npm import FakeNpm
    npm = FakeNpm()
    raw = npm.cert(5, "app.example.org", None, domains=("app.example.org",))
    raw.update(provider="letsencrypt", meta={"letsencrypt_agree": True},
               expires_on=(datetime.now(UTC) + timedelta(days=60, hours=1)).strftime("%Y-%m-%d %H:%M:%S"))
    npm.host(1, ["app.example.org"], cert=5)
    c = make_client(settings_factory(**_env(DNS_PROVIDER="none")), npm_transport=npm.transport())
    setup_account(c)
    html = c.get("/certificates").text
    assert tags_of(html, "letsencrypt") == "in_use"
    assert "60 days · NPM" in html and "unknown" in html
    assert re.search(r'pk-figure[^>]*>60</div>\s*<div class="pk-figure-unit">days left · <span[^>]*>NPM</span>',
                     c.get("/").text)
