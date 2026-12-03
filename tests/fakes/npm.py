# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for the NPM API, shaped after the answers measured on NPM 2.17.1."""

from __future__ import annotations

import json

import httpx

TOKEN = "fake-npm-token-" + "x" * 40
SECRET_IN_BODY = "-----BEGIN PRIVATE KEY-----FAKE"


class FakeNpm:
    def __init__(self, *, user="proxykeep@example.org", password="npm-password-123", roles=None,
                 permissions="default", requires_2fa=False, version=(2, 17, 1)):
        self.user, self.password = user, password
        self.roles = [] if roles is None else roles
        self.permissions = ({"visibility": "all", "proxy_hosts": "manage", "certificates": "manage",
                             "redirection_hosts": "hidden", "dead_hosts": "hidden", "streams": "hidden",
                             "access_lists": "view"} if permissions == "default" else permissions)
        self.requires_2fa = requires_2fa
        self.version = version
        self.calls: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(f"{request.method} {request.url.path}")
        path = request.url.path
        if request.method == "GET" and path == "/api/":
            v = self.version
            return httpx.Response(200, json={"status": "OK", "setup": True,
                                             "version": {"major": v[0], "minor": v[1], "revision": v[2]}})
        if request.method == "POST" and path == "/api/tokens":
            body = json.loads(request.content)
            if body.get("identity") != self.user or body.get("secret") != self.password:
                # NPM's error body; must never reach a log or an exception text
                return httpx.Response(401, json={"error": {"code": 401, "message": f"Invalid {SECRET_IN_BODY}"}})
            if self.requires_2fa:
                return httpx.Response(200, json={"requires_2fa": True, "challenge_token": "abc"})
            return httpx.Response(200, json={"token": TOKEN, "expires": "2099-01-01T00:00:00.000Z"})
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return httpx.Response(401, json={"error": {"message": "unauthorised"}})
        if request.method == "GET" and path == "/api/users/me":
            me = {"id": 2, "name": "ProxyKeep", "email": self.user, "roles": self.roles, "is_disabled": False}
            if request.url.params.get("expand") == "permissions" and self.permissions is not None:
                me["permissions"] = self.permissions
            return httpx.Response(200, json=me)
        return httpx.Response(404, json={"error": {"message": "not found"}})

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
