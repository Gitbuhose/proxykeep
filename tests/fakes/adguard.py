# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for the AdGuard Home API (basic auth), shaped after measured answers."""

from __future__ import annotations

import base64

import httpx


class FakeAdGuard:
    def __init__(self, *, user="admin", password="adguard-password-1", running=True, switch=True,
                 rewrites=None):
        self.user, self.password = user, password
        self.running = running
        self.switch = switch            # True/False, None for versions without the endpoint, "error" -> 500
        self.rewrites = rewrites if rewrites is not None else [
            {"domain": "app.example.org", "answer": "npm.example.org", "enabled": True},
            {"domain": "NPM.example.org", "answer": "192.0.2.10", "enabled": True},
            {"domain": "old.example.org", "answer": "192.0.2.99", "enabled": False},
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        want = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        if request.headers.get("authorization") != want:
            return httpx.Response(401, text="Unauthorized")
        path = request.url.path
        if path == "/control/status":
            return httpx.Response(200, json={"version": "v0.107.70", "running": self.running,
                                             "protection_enabled": True, "dns_addresses": ["192.0.2.53"]})
        if path == "/control/rewrite/settings":
            if self.switch is None:
                return httpx.Response(404, text="404 page not found")
            if self.switch == "error":
                return httpx.Response(500, text="internal error")
            return httpx.Response(200, json={"enabled": self.switch})
        if path == "/control/rewrite/list":
            return httpx.Response(200, json=self.rewrites)
        return httpx.Response(404, text="404 page not found")

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
