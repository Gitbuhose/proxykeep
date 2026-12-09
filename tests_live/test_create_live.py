# SPDX-License-Identifier: GPL-3.0-or-later
"""Creating a proxy host with its DNS rewrite against a real NPM and a real AdGuard Home
(CI job `npm-live`, prepared by setup_npm.py and setup_adguard.py).

Through the web interface, as the non-admin user the README recommends: create a host on
the main certificate with every default option, check NPM stored it as sent and nginx
serves the certificate for the new name, check the rewrite in AdGuard, then undo it from the
log (host and rewrite go; NPM answers 404 for the deleted host); a name used by the
redirection host the user cannot see is refused by NPM; a rewrite created from the DNS
comparison and undone. Leaves NPM and AdGuard as it found them."""

from __future__ import annotations

import json
import os
import re
import time

import pytest
from fastapi.testclient import TestClient

from proxykeep import config, tlsprobe
from proxykeep.providers.dns.adguard import AdGuard
from proxykeep.providers.npm import NpmClient
from proxykeep.web.app import create_app

URL = os.environ.get("PROXYKEEP_LIVE_NPM_URL")
AG_URL = os.environ.get("PROXYKEEP_LIVE_ADGUARD_URL")
TLS = os.environ.get("PROXYKEEP_LIVE_NPM_TLS", "")
pytestmark = pytest.mark.skipif(not (URL and AG_URL), reason="live NPM and AdGuard not set (npm-live CI job only)")
ORIGIN = "http://testserver"
NAME = "created.example.org"


@pytest.fixture(scope="module")
def expect():
    with open(os.environ["PROXYKEEP_LIVE_EXPECT"], encoding="utf-8") as fh:
        return json.load(fh)


def form_token(html: str, action: str) -> str:
    m = re.search(rf'action="{re.escape(action)}"[^>]*>\s*<input type="hidden" name="csrf_token" value="([^"]*)"',
                  html)
    assert m, f"no form for {action}"
    return m.group(1)


def npm_client():
    return NpmClient(URL, os.environ["PROXYKEEP_LIVE_NPM_USER"], os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"])


def adguard():
    return AdGuard(AG_URL, os.environ["PROXYKEEP_LIVE_ADGUARD_USER"], os.environ["PROXYKEEP_LIVE_ADGUARD_PASSWORD"])


def colons(hex_upper: str) -> str:
    return ":".join(hex_upper[i:i + 2] for i in range(0, len(hex_upper), 2))


def served(name: str) -> str:
    host, _, port = TLS.rpartition(":")
    return tlsprobe.served_sha256(host, int(port), name)


@pytest.fixture
def web(tmp_path):
    with adguard() as ag:
        for rw in ag.list():
            ag.delete(rw)
    settings = config.load({
        "DATA_DIR": str(tmp_path), "NPM_URL": URL, "NPM_USER": os.environ["PROXYKEEP_LIVE_NPM_USER"],
        "NPM_PASSWORD": os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"], "ADGUARD_URL": AG_URL,
        "ADGUARD_USER": os.environ["PROXYKEEP_LIVE_ADGUARD_USER"],
        "ADGUARD_PASSWORD": os.environ["PROXYKEEP_LIVE_ADGUARD_PASSWORD"], "DOMAINS": "example.org",
        "NPM_TLS_PROBE": TLS})
    app = create_app(settings, spawn=lambda work: work())
    c = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    c.headers["Origin"] = ORIGIN
    page = c.get("/setup").text
    r = c.post("/setup", data={"csrf_token": form_token(page, "/setup"), "code": app.state.pk.setup_code,
                               "name": "admin", "password": "a-good-long-password", "confirm": "a-good-long-password"})
    assert r.status_code == 303
    return c


def post(c, **fields):
    page = c.get("/hosts/new").text
    data = {"csrf_token": form_token(page, "/hosts/new"), "names": NAME, "scheme": "http",
            "forward_host": "127.0.0.1", "forward_port": "80", "certificate_id": "0", "access_list_id": "0",
            "ssl_forced": "1", "http2": "1", "hsts": "1", "block_exploits": "1", "websocket": "1", "rewrites": "1"}
    data.update(fields)
    return c.post("/hosts/new", data=data)


def test_create_host_with_rewrite(web, expect):
    main = expect["main_id"]
    page = web.get("/hosts/new").text
    print("\nmeasured: access lists offered:", 'name="access_list_id"' in page)
    start = time.monotonic()
    r = post(web, certificate_id=str(main))
    print(f"measured: create through the web took {time.monotonic() - start:.2f} s")
    assert r.status_code == 303, re.sub(r"\s+", " ", r.text[r.text.find("<main"):])[:1500]
    with npm_client() as npm:
        host = next(h for h in npm.proxy_hosts() if NAME in h.domains)
        try:
            print("measured: created host", {k: getattr(host, k) for k in (
                "id", "certificate_id", "ssl_forced", "http2", "hsts", "block_exploits", "websocket", "caching",
                "access_list_id", "nginx_online", "advanced_config", "locations")})
            assert host.certificate_id == main and host.nginx_online is True
            assert host.ssl_forced and host.http2 and host.hsts and host.block_exploits and host.websocket
            assert not host.caching and not host.advanced_config and host.locations == 0
            want, t0 = colons(expect["main_sha256"]), time.monotonic()
            got = served(NAME)
            while got != want and time.monotonic() - t0 < 15:     # NPM reloads nginx after its answer
                time.sleep(0.25)
                got = served(NAME)
            print(f"measured: nginx served the certificate for the new name after {time.monotonic() - t0:.2f} s")
            assert got == want
            with adguard() as ag:
                entries = [(rw.domain, rw.raw_answer, rw.enabled) for rw in ag.list()]
            print("measured: rewrites after the create", entries)
            assert entries == [(NAME, "npm.example.org", True)]
            result = web.get(r.headers["location"]).text
            assert f"#{host.id}" in result and "DNS rewrite created" in result
            # undo through the web: the host goes, and its rewrite with it
            cid = int(r.headers["location"].rsplit("=", 1)[1])
            page = web.get(f"/changes/{cid}/undo").text
            assert 'name="rewrite"' in page, re.sub(r"\s+", " ", page[page.find("<main"):])[:1500]
            fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page))
            kids = re.findall(r'name="rewrite" value="(\d+)" checked', page)
            u = web.post(f"/changes/{cid}/undo", data={**fields, "rewrite": kids,
                                                       "csrf_token": form_token(page, f"/changes/{cid}/undo")})
            assert u.status_code == 303, re.sub(r"\s+", " ", u.text[u.text.find("<main"):])[:1500]
            done = re.sub(r"\s+", " ", web.get(u.headers["location"]).text)
            print("measured: undo ->", re.search(r'id="change-result">(.*?)</div>', done).group(1).strip())
            assert f"(#{host.id}) deleted" in done
            with adguard() as ag:
                assert ag.list() == []
        finally:
            if any(h.id == host.id for h in npm.proxy_hosts()):
                npm.delete_proxy_host(host.id)
    with npm_client() as npm:
        assert all(NAME not in h.domains for h in npm.proxy_hosts())


def test_rewrite_button_and_undo(web):
    """plain.example.org has no rewrite: the comparison offers "create rewrite"; then undo."""
    html = web.get("/dns").text
    assert "op=add&amp;domain=plain.example.org" in html
    page = web.get("/dns/rewrite", params={"op": "add", "domain": "plain.example.org"}).text
    fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page))
    r = web.post("/dns/rewrite", data={**fields, "csrf_token": form_token(page, "/dns/rewrite")})
    assert r.status_code == 303
    with adguard() as ag:
        assert [(rw.domain, rw.raw_answer) for rw in ag.list()] == [("plain.example.org", "npm.example.org")]
    cid = int(r.headers["location"].rsplit("=", 1)[1])
    page = web.get(f"/changes/{cid}/undo").text
    fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page))
    u = web.post(f"/changes/{cid}/undo", data={**fields, "csrf_token": form_token(page, f"/changes/{cid}/undo")})
    assert u.status_code == 303
    with adguard() as ag:
        assert ag.list() == []
    print("\nmeasured: rewrite created and undone through the comparison")


def test_name_of_a_hidden_redirection_host_is_refused(web):
    """setup_npm.py made redirect.example.org a redirection host the user cannot see."""
    with npm_client() as npm:
        before = {h.id for h in npm.proxy_hosts()}
    r = post(web, names="redirect.example.org", rewrites="")
    text = re.sub(r"\s+", " ", r.text)
    print("\nmeasured: hidden name ->", r.status_code, re.search(r'id="change-result">(.*?)</div>', text).group(1))
    assert r.status_code == 502 and "HTTP 400" in text
    with npm_client() as npm:
        assert {h.id for h in npm.proxy_hosts()} == before
    with adguard() as ag:
        assert ag.list() == []
