# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for the AdGuard Home API (basic auth), shaped after measured answers
(writing: measured on v1.0.2, see proxykeep/providers/dns/adguard.py)."""

from __future__ import annotations

import base64
import json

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
        self.writes: list[tuple[str, dict]] = []     # (path, body) of every write
        self.fail_write: int | None = None             # answer every write with this status
        self.on_list = None                            # callable() before every list answer

    @staticmethod
    def _valid_answer(answer: str) -> bool:
        import ipaddress
        if answer in ("A", "AAAA"):
            return True
        try:
            ipaddress.ip_address(answer)
            return True
        except ValueError:
            pass
        labels = answer.rstrip(".").split(".")
        return len(labels) > 1 and all(lab and lab.replace("-", "").isalnum() for lab in labels)

    def _write(self, request: httpx.Request) -> httpx.Response:
        if request.headers.get("content-type") != "application/json":
            return httpx.Response(415, text="only content-type application/json is allowed")
        body = json.loads(request.content)
        self.writes.append((request.url.path, body))
        if self.fail_write:
            return httpx.Response(self.fail_write, text="error")
        path = request.url.path
        if path == "/control/rewrite/add":
            if not self._valid_answer(body["answer"]):
                return httpx.Response(400, text=f"normalizing: invalid CNAME target {body['answer']!r}")
            self.rewrites.append({"domain": body["domain"].lower().rstrip("."), "answer": body["answer"],
                                  "enabled": body.get("enabled", True)})
        elif path == "/control/rewrite/delete":
            self.rewrites = [r for r in self.rewrites
                             if not (r["domain"] == body["domain"] and r["answer"] == body["answer"])]
        elif path == "/control/rewrite/update":
            t, u = body["target"], body["update"]
            for i, r in enumerate(self.rewrites):
                if r["domain"] == t["domain"] and r["answer"] == t["answer"]:
                    if not self._valid_answer(u["answer"]):
                        return httpx.Response(400, text="normalizing")
                    self.rewrites[i] = {"domain": u["domain"].lower().rstrip("."), "answer": u["answer"],
                                        "enabled": u.get("enabled", r.get("enabled", True))}
                    break
            else:
                return httpx.Response(400, text="target rule not found")
        return httpx.Response(200)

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
            if self.on_list:
                self.on_list()
            return httpx.Response(200, json=[dict(r) for r in self.rewrites])
        if request.method in ("POST", "PUT") and path in (
                "/control/rewrite/add", "/control/rewrite/delete", "/control/rewrite/update"):
            return self._write(request)
        return httpx.Response(404, text="404 page not found")

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
