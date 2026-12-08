# SPDX-License-Identifier: GPL-3.0-or-later
"""Switch test against a real NPM (CI job `npm-live`, prepared by setup_npm.py).

Through the web interface, as the non-admin user the README recommends: the preview
checks the spare certificate (chain to the CI CA given as EXTRA_CA_FILE), a switch moves
the enabled host app.example.org (probe host) and the disabled off.example.org, the TLS
probe asks NPM's port 443 which certificate it serves, then undo puts both back.

Measures on the way: PUT with nothing but certificate_id as a non-admin, NPM's answer
(nginx_online), the PUT on a disabled host, and when nginx serves the new certificate.
Runs after test_npm_live.py (file order) and leaves NPM as it found it."""

from __future__ import annotations

import json
import os
import re

import pytest
from fastapi.testclient import TestClient

from proxykeep import config, tlsprobe
from proxykeep.providers.npm import NpmClient
from proxykeep.web.app import create_app

URL = os.environ.get("PROXYKEEP_LIVE_NPM_URL")
TLS = os.environ.get("PROXYKEEP_LIVE_NPM_TLS", "")
pytestmark = pytest.mark.skipif(not URL, reason="PROXYKEEP_LIVE_NPM_URL not set (only in the npm-live CI job)")
ORIGIN = "http://testserver"


@pytest.fixture(scope="module")
def expect():
    with open(os.environ["PROXYKEEP_LIVE_EXPECT"], encoding="utf-8") as fh:
        return json.load(fh)


def colons(hex_upper: str) -> str:
    return ":".join(hex_upper[i:i + 2] for i in range(0, len(hex_upper), 2))


def form_token(html: str, action: str) -> str:
    m = re.search(rf'action="{re.escape(action)}"[^>]*>\s*<input type="hidden" name="csrf_token" value="([^"]*)"',
                  html)
    assert m, f"no form for {action}"
    return m.group(1)


def npm_client():
    return NpmClient(URL, os.environ["PROXYKEEP_LIVE_NPM_USER"], os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"])


def served(name: str) -> str:
    host, _, port = TLS.rpartition(":")
    return tlsprobe.served_sha256(host, int(port), name)


def test_nginx_serves_the_certificate_by_name(expect):
    """test_npm_live.py ends with a PUT back to the main certificate, and NPM reloads nginx
    only after its answer (design.md): wait for the reload instead of asking at once (that
    race failed once in CI, 2026-12-08)."""
    import time
    want, start = colons(expect["main_sha256"]), time.monotonic()
    got = served("app.example.org")
    while got != want and time.monotonic() - start < 15:
        time.sleep(0.25)
        got = served("app.example.org")
    print(f"\nmeasured: nginx served the main certificate after {time.monotonic() - start:.2f} s")
    assert got == want


def test_switch_and_undo_through_the_web(expect, tmp_path):
    ca = tmp_path / "ci-ca.pem"
    ca.write_text(expect["ca_pem"])
    settings = config.load({
        "DATA_DIR": str(tmp_path), "NPM_URL": URL, "NPM_USER": os.environ["PROXYKEEP_LIVE_NPM_USER"],
        "NPM_PASSWORD": os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"], "DNS_PROVIDER": "none",
        "NPM_TLS_PROBE": TLS, "EXTRA_CA_FILE": str(ca)})
    app = create_app(settings, spawn=lambda work: work())          # run inline: the test waits for the result
    c = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    c.headers["Origin"] = ORIGIN
    page = c.get("/setup").text
    r = c.post("/setup", data={"csrf_token": form_token(page, "/setup"), "code": app.state.pk.setup_code,
                               "name": "admin", "password": "a-good-long-password", "confirm": "a-good-long-password"})
    assert r.status_code == 303

    main, spare = expect["main_id"], expect["spare_id"]
    app_id, off_id = expect["hosts"]["app.example.org"], expect["hosts"]["off.example.org"]
    page = c.get(f"/switch?from={main}&to={spare}").text
    assert 'id="sw-ok"' in page, "the spare certificate must pass the checks"
    print("preview chain:", re.search(r'id="sw-ok">(.*?)</div>', page, re.S).group(1).split())

    with npm_client() as npm:
        before = {h.id: h for h in npm.proxy_hosts()}
    assert before[off_id].enabled is False
    print("disabled host before: nginx_online", before[off_id].nginx_online)

    r = c.post("/switch", data={"csrf_token": form_token(page, "/switch"), "cert_from": str(main),
                                "cert_to": str(spare), "host": [str(app_id), str(off_id)]})
    assert r.status_code == 303, r.text[:300]
    run_page = c.get(r.headers["location"]).text
    rows = re.findall(r"<tr>\s*<td class=\"text-break\">(.*?)</td>\s*<td>(.*?)</td>\s*<td class=\"small\">(.*?)</td>"
                      r"\s*<td class=\"small text-nowrap\">(.*?)</td>", run_page, re.S)
    for row in rows:
        print("switch row:", " | ".join(" ".join(re.sub(r"<[^>]+>", " ", x).split()) for x in row))
    assert "2 of 2 switched" in run_page, run_page[run_page.find("<main"):][:2000]
    assert "without TLS probe" not in run_page                  # ProxyKeep's own probe ran and passed

    with npm_client() as npm:
        after = {h.id: h for h in npm.proxy_hosts()}
    assert after[app_id].certificate_id == spare and after[off_id].certificate_id == spare
    assert after[app_id].nginx_online is True
    assert after[off_id].enabled is False                        # the PUT did not switch the host on
    print("disabled host after: nginx_online", after[off_id].nginx_online)
    assert served("app.example.org") == colons(expect["spare_sha256"])
    for field in ("forward_host", "forward_port", "ssl_forced", "http2", "access_list_id", "domains"):
        assert getattr(after[app_id], field) == getattr(before[app_id], field), field      # nothing else changed

    run_id = int(r.headers["location"].rsplit("/", 1)[1])
    r = c.post(f"/runs/{run_id}/undo", data={"csrf_token": form_token(run_page, f"/runs/{run_id}/undo")})
    assert r.status_code == 303
    undo_page = c.get(r.headers["location"]).text
    assert "2 of 2 switched" in undo_page, undo_page[undo_page.find("<main"):][:2000]
    assert "without TLS probe" not in undo_page
    with npm_client() as npm:
        back = {h.id: h for h in npm.proxy_hosts()}
    assert back[app_id].certificate_id == main and back[off_id].certificate_id == main
    assert served("app.example.org") == colons(expect["main_sha256"])
    assert c.get(f"/runs/{run_id}").text.count(">undone<") == 2
