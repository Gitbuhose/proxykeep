# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for the NPM API, shaped after the answers measured on NPM 2.17.1.

Proxy hosts and certificates are raw NPM objects (`hosts`, `certs`); host() and cert()
build typical ones. Each sign-in hands out a new token; revoke() makes all of them
invalid, like an NPM restart with a new secret.

PUT /api/nginx/proxy-hosts/{id} follows NPM's source and the HomeKeep measurement: the
schema allows no unknown fields, the new certificate_id is saved *before* the nginx
test, and a failing test leaves the host with meta.nginx_online false – the answer is
then either the host (`nginx_fail[...] = "answer"`) or an HTTP 500 (`"error"`).
`put_fail[id] = (status, saved)` answers with an error, optionally after saving."""

from __future__ import annotations

import json
import re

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
        self.hosts: list[dict] = []
        self.certs: list[dict] = []
        self.valid_tokens: set[str] = set()
        self.logins = 0
        self.fail: dict[str, int] = {}          # path -> HTTP status to answer with
        self.puts: list[tuple[int, dict]] = []  # every PUT body, in order
        self.nginx_fail: dict[tuple[int, int], str] = {}   # (host, certificate) -> "answer" or "error"
        self.put_fail: dict[int, tuple[int, bool]] = {}    # host -> (HTTP status, id saved anyway)
        self.get_fail: set[int] = set()                    # hosts whose single GET fails with 500
        self.on_put = None                                  # callable(host_id, body) for tests

    def revoke(self) -> None:
        self.valid_tokens.clear()

    def host(self, hid, domains, *, cert=0, enabled=True, acl=0, acl_name="Internal only", online=True, **kw):
        h = {"id": hid, "created_on": "2026-01-01 10:00:00", "modified_on": "2026-01-01 10:00:00", "owner_user_id": 1,
             "domain_names": domains, "forward_host": "192.0.2.20", "forward_port": 8080, "forward_scheme": "http",
             "access_list_id": acl, "certificate_id": cert, "ssl_forced": bool(cert), "caching_enabled": False,
             "block_exploits": True, "advanced_config": "", "allow_websocket_upgrade": False, "http2_support": True,
             "enabled": enabled, "locations": [], "hsts_enabled": False, "hsts_subdomains": False,
             "meta": {"letsencrypt_agree": False, "dns_challenge": False, "nginx_online": online, "nginx_err": None}}
        if acl:
            h["access_list"] = {"id": acl, "name": acl_name, "meta": {}}
        h.update(kw)
        self.hosts.append(h)
        return h

    def cert(self, cid, name, cert_pem, chain=None, *, domains=("*.example.org", "example.org"), extra_meta=None):
        meta = {"certificate": cert_pem}
        if chain is not None:
            meta["intermediate_certificate"] = chain
        meta.update(extra_meta or {})
        c = {"id": cid, "created_on": "2026-06-12 08:00:00", "modified_on": "2026-06-12 08:00:00",
             "owner_user_id": 1, "provider": "other", "nice_name": name, "domain_names": list(domains),
             "expires_on": "2026-12-27 22:59:59", "meta": meta}
        self.certs.append(c)
        return c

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
            self.logins += 1
            token = TOKEN if self.logins == 1 else f"{TOKEN}-{self.logins}"
            self.valid_tokens.add(token)
            return httpx.Response(200, json={"token": token, "expires": "2099-01-01T00:00:00.000Z"})
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or auth[7:] not in self.valid_tokens:
            return httpx.Response(401, json={"error": {"message": "unauthorised"}})
        if path in self.fail:
            return httpx.Response(self.fail[path], json={"error": {"message": SECRET_IN_BODY}})
        if request.method == "GET" and path == "/api/users/me":
            me = {"id": 2, "name": "ProxyKeep", "email": self.user, "roles": self.roles, "is_disabled": False}
            if request.url.params.get("expand") == "permissions" and self.permissions is not None:
                me["permissions"] = self.permissions
            return httpx.Response(200, json=me)
        if request.method == "GET" and path == "/api/nginx/proxy-hosts":
            if not isinstance(self.hosts, list):
                return httpx.Response(200, json=self.hosts)
            out = []
            for h in self.hosts:
                h = dict(h)
                if "access_list" not in request.url.params.get("expand", "").split(","):
                    h.pop("access_list", None)
                out.append(h)
            return httpx.Response(200, json=out)
        m = re.fullmatch(r"/api/nginx/proxy-hosts/(\d+)", path)
        if m:
            return self._one_host(request, int(m.group(1)))
        if request.method == "GET" and path == "/api/nginx/certificates":
            return httpx.Response(200, json=self.certs)
        if request.method == "GET" and path in ("/api/nginx/redirection-hosts", "/api/nginx/dead-hosts",
                                                "/api/nginx/streams"):
            return httpx.Response(403, json={"error": {"message": "Permission Denied"}})
        return httpx.Response(404, json={"error": {"message": "not found"}})

    PUT_FIELDS = {"domain_names", "forward_scheme", "forward_host", "forward_port", "access_list_id",
                  "certificate_id", "ssl_forced", "hsts_enabled", "hsts_subdomains", "http2_support",
                  "block_exploits", "caching_enabled", "allow_websocket_upgrade", "advanced_config", "enabled",
                  "meta", "locations"}

    def find(self, hid: int) -> dict | None:
        return next((h for h in self.hosts if h["id"] == hid), None)

    def _one_host(self, request: httpx.Request, hid: int) -> httpx.Response:
        h = self.find(hid)
        if h is None:
            return httpx.Response(404, json={"error": {"message": "Not Found"}})
        if request.method == "GET":
            if hid in self.get_fail:
                return httpx.Response(500, json={"error": {"message": SECRET_IN_BODY}})
            return httpx.Response(200, json=h)
        if request.method != "PUT":
            return httpx.Response(404, json={"error": {"message": "not found"}})
        body = json.loads(request.content)
        if not isinstance(body, dict) or not body or set(body) - self.PUT_FIELDS:
            return httpx.Response(400, json={"error": {"message": "data must NOT have additional properties"}})
        if "advanced_config" in body and "admin" not in self.roles:
            return httpx.Response(403, json={"error": {"message": "Permission Denied"}})
        self.puts.append((hid, body))
        if self.on_put:
            self.on_put(hid, body)
        if hid in self.put_fail:
            status, saved = self.put_fail[hid]
            if saved:
                h.update(body)
            return httpx.Response(status, json={"error": {"message": SECRET_IN_BODY}})
        h.update(body)                                     # saved before the nginx test
        if h["enabled"]:
            fail = self.nginx_fail.get((hid, h["certificate_id"]))
            h["meta"] = {**h["meta"], "nginx_online": not fail, "nginx_err": "nginx: [emerg] test" if fail else None}
            if fail == "error":
                return httpx.Response(500, json={"error": {"message": SECRET_IN_BODY}})
        return httpx.Response(200, json=h)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
