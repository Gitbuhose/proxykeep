# SPDX-License-Identifier: GPL-3.0-or-later
"""Helpers for web tests: build the app, read form tokens, walk through setup and sign-in."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient

from proxykeep.web.app import create_app

ORIGIN = "http://testserver"
PASSWORD = "a-good-long-password"


def make_client(settings, **kw) -> TestClient:
    app = create_app(settings, **kw)
    client = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    client.headers["Origin"] = ORIGIN
    return client


def token(html: str, action: str) -> str:
    m = re.search(rf'action="{re.escape(action)}"[^>]*>\s*<input type="hidden" name="csrf_token" value="([^"]*)"', html)
    assert m, f"no form for {action}"
    return m.group(1)


def setup_account(client: TestClient, name: str = "admin", password: str = PASSWORD):
    page = client.get("/setup")
    assert page.status_code == 200
    code = client.app.state.pk.setup_code
    return client.post("/setup", data={"csrf_token": token(page.text, "/setup"), "code": code, "name": name,
                                       "password": password, "confirm": password})


def login(client: TestClient, name: str = "admin", password: str = PASSWORD):
    page = client.get("/login")
    assert page.status_code == 200, page.status_code
    return client.post("/login", data={"csrf_token": token(page.text, "/login"), "name": name, "password": password})
