# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for the NPM API, shaped after the answers measured on NPM 2.17.1.

Proxy hosts and certificates are raw NPM objects (`hosts`, `certs`); host() and cert()
build typical ones. Each sign-in hands out a new token; revoke() makes all of them
invalid with 401, like a password change since the sign-in. As in NPM 2.17.1, a refused
sign-in is 400; `disabled` refuses the sign-in and every token with 400 (a disabled or
deleted account), and after `login_limit` failed sign-ins the answer is 429.

PUT /api/nginx/proxy-hosts/{id} follows NPM's source and the HomeKeep measurement: the
schema allows no unknown fields, the new certificate_id is saved *before* the nginx
test, and a failing test leaves the host with meta.nginx_online false – the answer is
then either the host (`nginx_fail[...] = "answer"`) or an HTTP 500 (`"error"`).
`put_fail[id] = (status, saved)` answers with an error, optionally after saving.

Certificates (stage 2b), after NPM's source (internal/certificate.js, read in HomeKeep):
POST /api/nginx/certificates creates an empty entry (schema: no unknown fields);
POST …/{id}/upload takes only multipart parts with a file name, checks that the
certificate is not expired and that the key is valid and fits, stores the files and
answers with them – the private key included; DELETE refuses (400) while a host uses
the certificate, also host types the user cannot see (`hidden_use`), and only hides the
entry (soft delete). Every uploaded key is kept in `keys` so tests can search for it.

Creating proxy hosts (stage 3), after NPM's source (internal/proxy-host.js, host.js):
POST /api/nginx/proxy-hosts checks every name against all host types, also those the user
cannot see (`hidden_names`), and refuses with 400 "… is already in use"; a non-empty
`advanced_config` from a non-admin is refused (403); the row is saved before the nginx
test, and a failing test (`create_nginx_fail`) leaves it saved with nginx_online false.
DELETE …/proxy-hosts/{id} removes it (NPM: soft delete). GET /api/nginx/access-lists
needs the access-list right (`permissions["access_lists"]`)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from email.parser import BytesParser
from email.policy import HTTP

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization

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
        self.get_fail_once: set[int] = set()               # ... only the first time
        self.on_put = None                                  # callable(host_id, body) for tests
        self.next_cert_id = 100
        self.hidden_use: set[int] = set()                  # certificates used by hosts we cannot see
        self.deleted: list[int] = []
        self.uploads: list[dict] = []                      # every upload: part names, file names, types
        self.keys: list[str] = []                          # every key NPM received (tests search for it)
        self.upload_fail: int | None = None                # answer uploads with this status
        self.create_fail: int | None = None
        self.create_lost: str | None = None                # "timeout" or "protocol": created, answer lost
        self.upload_lost = False                           # files stored, answer lost (timeout)
        self.delete_fail: int | None = None
        self.mangle_chain = False                          # store a different chain than sent
        self.get_cert_fail: set[int] = set()
        self.disabled = False                              # account disabled: sign-in and tokens refused (400)
        self.login_limit: int | None = None                # failed sign-ins before NPM answers 429
        self.failed_logins = 0
        self.next_host_id = 50
        self.hidden_names: set[str] = set()                # names used by hosts the user cannot see
        self.create_nginx_fail = False
        self.host_create_fail: int | None = None
        # created, answer lost: "timeout", "protocol", "drop" (connection dropped), "500";
        # not created, answer lost: "refused_timeout"
        self.host_create_lost: str | None = None
        self.pending_reads = 0                             # GETs of a new host before nginx_online is set
        self.on_create = None                              # callable(body) at the start of a POST
        self.host_delete_fail: int | None = None
        self.host_delete_lost = False                      # deleted, answer lost (timeout)
        self.host_creates: list[dict] = []                 # every POST body
        self.host_deletes: list[int] = []
        self.create_mangle: dict = {}                      # fields NPM stores differently than sent
        self.access_lists = [{"id": 3, "name": "Internal only"}, {"id": 4, "name": "Admins"}]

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
            if self.login_limit is not None and self.failed_logins >= self.login_limit:
                return httpx.Response(429, headers={"Retry-After": "60"},
                                      json={"error": {"code": 429, "message": "Too many login attempts."}})
            if body.get("identity") != self.user or body.get("secret") != self.password or self.disabled:
                # NPM 2.17.1 refuses a sign-in with 400 (AuthError); its error body must never
                # reach a log or an exception text
                self.failed_logins += 1
                return httpx.Response(400, json={"error": {"code": 400, "message": f"Invalid {SECRET_IN_BODY}"}})
            if self.requires_2fa:
                return httpx.Response(200, json={"requires_2fa": True, "challenge_token": "abc"})
            self.logins += 1
            token = TOKEN if self.logins == 1 else f"{TOKEN}-{self.logins}"
            self.valid_tokens.add(token)
            return httpx.Response(200, json={"token": token, "expires": "2099-01-01T00:00:00.000Z"})
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or auth[7:] not in self.valid_tokens:
            return httpx.Response(401, json={"error": {"message": "unauthorised"}})
        if self.disabled:                                  # "User cannot be loaded for Token"
            return httpx.Response(400, json={"error": {"code": 400, "message": SECRET_IN_BODY}})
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
        if request.method == "POST" and path == "/api/nginx/proxy-hosts":
            return self._create_host(request)
        if request.method == "GET" and path == "/api/nginx/access-lists":
            if (self.permissions or {}).get("access_lists", "hidden") == "hidden" and "admin" not in self.roles:
                return httpx.Response(403, json={"error": {"message": "Permission Denied"}})
            return httpx.Response(200, json=self.access_lists)
        m = re.fullmatch(r"/api/nginx/proxy-hosts/(\d+)", path)
        if m:
            return self._one_host(request, int(m.group(1)))
        if request.method == "GET" and path == "/api/nginx/certificates":
            return httpx.Response(200, json=self.certs)
        if request.method == "POST" and path == "/api/nginx/certificates":
            return self._create_cert(request)
        m = re.fullmatch(r"/api/nginx/certificates/(\d+)(/upload)?", path)
        if m:
            return self._one_cert(request, int(m.group(1)), bool(m.group(2)))
        if request.method == "GET" and path in ("/api/nginx/redirection-hosts", "/api/nginx/dead-hosts",
                                                "/api/nginx/streams"):
            return httpx.Response(403, json={"error": {"message": "Permission Denied"}})
        return httpx.Response(404, json={"error": {"message": "not found"}})

    PUT_FIELDS = {"domain_names", "forward_scheme", "forward_host", "forward_port", "access_list_id",
                  "certificate_id", "ssl_forced", "hsts_enabled", "hsts_subdomains", "http2_support",
                  "block_exploits", "caching_enabled", "allow_websocket_upgrade", "advanced_config", "enabled",
                  "meta", "locations"}

    POST_FIELDS = PUT_FIELDS | {"trust_forwarded_proto"}

    def _create_host(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if not isinstance(body, dict) or set(body) - self.POST_FIELDS or not {
                "domain_names", "forward_scheme", "forward_host", "forward_port"} <= set(body):
            return httpx.Response(400, json={"error": {"message": "data must NOT have additional properties"}})
        self.host_creates.append(body)
        if self.on_create:
            self.on_create(body)
        if self.host_create_lost == "refused_timeout":
            raise httpx.ReadTimeout("lost", request=request)
        if self.host_create_fail:
            return httpx.Response(self.host_create_fail, json={"error": {"message": SECRET_IN_BODY}})
        used = {d.lower() for h in self.hosts for d in h["domain_names"]} | self.hidden_names
        for name in body["domain_names"]:
            if name.lower() in used:
                return httpx.Response(400, json={"error": {"code": 400, "message": f"{name} is already in use"}})
        if str(body.get("advanced_config") or "").strip() and "admin" not in self.roles:
            return httpx.Response(403, json={"error": {"message": "Permission Denied"}})
        hid = self.next_host_id
        self.next_host_id += 1
        h = self.host(hid, list(body["domain_names"]), cert=body.get("certificate_id", 0),
                      acl=body.get("access_list_id", 0), online=not self.create_nginx_fail)
        for key in self.PUT_FIELDS - {"meta", "locations", "advanced_config", "domain_names"}:
            if key in body:
                h[key] = body[key]
        h.setdefault("hsts_subdomains", False)
        h.update(self.create_mangle)
        if self.create_nginx_fail:
            h["meta"]["nginx_err"] = "nginx: [emerg] test"
        if self.pending_reads:
            h["meta"].pop("nginx_online", None)
            h["_pending"] = self.pending_reads
        if self.host_create_lost == "timeout":
            raise httpx.ReadTimeout("lost", request=request)
        if self.host_create_lost == "protocol":
            return httpx.Response(200, text="<html>")
        if self.host_create_lost == "drop":
            raise httpx.RemoteProtocolError("Server disconnected without sending a response.", request=request)
        if self.host_create_lost == "500":
            return httpx.Response(500, json={"error": {"message": SECRET_IN_BODY}})
        return httpx.Response(201, json=h)

    def find(self, hid: int) -> dict | None:
        return next((h for h in self.hosts if h["id"] == hid), None)

    def _one_host(self, request: httpx.Request, hid: int) -> httpx.Response:
        h = self.find(hid)
        if h is None:
            return httpx.Response(404, json={"error": {"message": "Not Found"}})
        if request.method == "GET":
            if hid in self.get_fail:
                return httpx.Response(500, json={"error": {"message": SECRET_IN_BODY}})
            if hid in self.get_fail_once:
                self.get_fail_once.discard(hid)
                return httpx.Response(500, json={"error": {"message": SECRET_IN_BODY}})
            if h.get("_pending"):                          # NPM still in its nginx test (source)
                h["_pending"] -= 1
                if not h["_pending"]:
                    h["meta"]["nginx_online"] = not self.create_nginx_fail
            return httpx.Response(200, json={k: v for k, v in h.items() if k != "_pending"})
        if request.method == "DELETE":
            if self.host_delete_fail:
                return httpx.Response(self.host_delete_fail, json={"error": {"message": SECRET_IN_BODY}})
            self.hosts.remove(h)
            self.host_deletes.append(hid)
            if self.host_delete_lost:
                raise httpx.ReadTimeout("lost", request=request)
            return httpx.Response(200, json=True)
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

    def find_cert(self, cid: int) -> dict | None:
        return next((c for c in self.certs if c["id"] == cid), None)

    def _create_cert(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if not isinstance(body, dict) or body.get("provider") is None or set(body) - {"provider", "nice_name",
                                                                                     "domain_names", "meta"}:
            return httpx.Response(400, json={"error": {"message": "data must NOT have additional properties"}})
        if self.create_fail:
            return httpx.Response(self.create_fail, json={"error": {"message": SECRET_IN_BODY}})
        cid = self.next_cert_id
        self.next_cert_id += 1
        c = {"id": cid, "created_on": "2026-12-03 20:00:00", "modified_on": "2026-12-03 20:00:00",
             "owner_user_id": 2, "provider": body["provider"], "nice_name": body.get("nice_name", ""),
             "domain_names": [], "expires_on": None, "meta": {}}
        self.certs.append(c)
        if self.create_lost == "timeout":
            raise httpx.ReadTimeout("answer lost", request=request)
        if self.create_lost == "protocol":
            return httpx.Response(201, content=b"<html>proxy error</html>")
        return httpx.Response(201, json=c)

    def _parts(self, request: httpx.Request) -> dict[str, tuple[str | None, str, bytes]]:
        head = f"Content-Type: {request.headers['content-type']}\r\n\r\n".encode()
        msg = BytesParser(policy=HTTP).parsebytes(head + request.content)
        out = {}
        for part in msg.iter_parts():
            out[part.get_param("name", header="content-disposition")] = (
                part.get_filename(), part.get_content_type(), part.get_payload(decode=True))
        return out

    def _one_cert(self, request: httpx.Request, cid: int, is_upload: bool) -> httpx.Response:
        c = self.find_cert(cid)
        if c is None:
            return httpx.Response(404, json={"error": {"message": "Not Found"}})
        if request.method == "GET" and not is_upload:
            if cid in self.get_cert_fail:
                return httpx.Response(500, json={"error": {"message": SECRET_IN_BODY}})
            return httpx.Response(200, json=c)
        if request.method == "DELETE" and not is_upload:
            if self.delete_fail:
                return httpx.Response(self.delete_fail, json={"error": {"message": SECRET_IN_BODY}})
            if cid in self.hidden_use or any(h["certificate_id"] == cid for h in self.hosts):
                return httpx.Response(400, json={"error": {"message": "Certificate is in use by 1 host(s)"}})
            self.certs.remove(c)                           # soft delete: gone from every list
            self.deleted.append(cid)
            return httpx.Response(200, json=True)
        if request.method != "POST" or not is_upload:
            return httpx.Response(404, json={"error": {"message": "not found"}})
        parts = self._parts(request)
        self.uploads.append({k: (v[0], v[1]) for k, v in parts.items()})
        files = {k: v[2].decode() for k, v in parts.items() if v[0]}       # express-fileupload: files only
        if "certificate_key" in files:
            self.keys.append(files["certificate_key"])
        if not files:
            return httpx.Response(400, json={"error": {"message": "No files were uploaded"}})
        if self.upload_fail:
            return httpx.Response(self.upload_fail, json={"error": {"message": SECRET_IN_BODY}})
        try:
            cert = x509.load_pem_x509_certificate(files["certificate"].encode())
            key = serialization.load_pem_private_key(files["certificate_key"].encode(), password=None)
        except Exception:  # noqa: BLE001
            return httpx.Response(400, json={"error": {"message": "Certificate or key is not valid"}})
        if cert.not_valid_after_utc <= datetime.now(UTC):
            return httpx.Response(400, json={"error": {"message": "Certificate has expired"}})
        spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        if key.public_key().public_bytes(*spki) != cert.public_key().public_bytes(*spki):
            return httpx.Response(400, json={"error": {"message": "Certificate Key is not valid"}})
        chain = files.get("intermediate_certificate")
        if self.mangle_chain:
            chain = files["certificate"]
        c["meta"] = {"certificate": files["certificate"], **({"intermediate_certificate": chain} if chain else {})}
        c["expires_on"] = cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S")
        if self.upload_lost:
            raise httpx.ReadTimeout("answer lost", request=request)
        answer = {"certificate": files["certificate"], "certificate_key": files["certificate_key"]}
        if chain:
            answer["intermediate_certificate"] = chain
        return httpx.Response(200, json=answer)                # NPM's answer holds the key

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
