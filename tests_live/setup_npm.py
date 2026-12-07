# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare a fresh NPM container for the live read test (CI job `npm-live`).

Creates, through NPM's own API:
- a non-admin user with visibility "all" and manage rights on proxy hosts and
  certificates (what the README recommends for ProxyKeep);
- two custom certificates from a CA made here (keys only in memory, sent to NPM only);
- three proxy hosts, one of them with a domain in mixed case, one without certificate;
- a fourth host on the main certificate that is then disabled (stage 2 switches it too);
- two certificates that expire two minutes after the set-up (stage 2b deletes them),
  one of them used by a redirection host the non-admin user may not see.

Writes the expected values (no secrets; the CA certificate is public) to the JSON file
named in PROXYKEEP_LIVE_EXPECT, for the tests in tests_live/. Prints what it measured.

Not measured before: how NPM 2.17.1 creates its first user. The script tries the
INITIAL_ADMIN_* variables, then the old default account, then the first-user set-up, and
says which one worked.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# Every change to a host reloads NPM's nginx, which drops idle kept-alive connections to the
# admin port (see docs/design.md): one connection per request, as in ProxyKeep.
NO_KEEPALIVE = httpx.Limits(max_keepalive_connections=0)
URL = os.environ["PROXYKEEP_LIVE_NPM_URL"].rstrip("/")
ADMIN = os.environ["PROXYKEEP_LIVE_NPM_ADMIN"]
ADMIN_PW = os.environ["PROXYKEEP_LIVE_NPM_ADMIN_PASSWORD"]
USER = os.environ["PROXYKEEP_LIVE_NPM_USER"]
USER_PW = os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"]
EXPECT = os.environ["PROXYKEEP_LIVE_EXPECT"]


def say(text: str) -> None:
    print(f"setup-npm: {text}", flush=True)


def wait_ready(c: httpx.Client) -> dict:
    for _ in range(90):
        try:
            r = c.get("/api/", timeout=5)
            if r.status_code == 200 and r.json().get("status") == "OK":
                return r.json()
        except (httpx.HTTPError, ValueError):
            pass
        time.sleep(2)
    sys.exit("setup-npm: NPM did not come up within 180 s")


def token(c: httpx.Client, identity: str, secret: str) -> str | None:
    r = c.post("/api/tokens", json={"identity": identity, "secret": secret})
    if r.status_code == 200 and r.json().get("token"):
        return r.json()["token"]
    return None


def admin_token(c: httpx.Client, info: dict) -> str:
    t = token(c, ADMIN, ADMIN_PW)
    if t:
        say("first user came from INITIAL_ADMIN_EMAIL / INITIAL_ADMIN_PASSWORD")
        return t
    t = token(c, "admin@example.com", "changeme")
    if t:
        say("first user is the old default account; changing it")
        me = c.get("/api/users/me", headers={"Authorization": f"Bearer {t}"}).json()
        h = {"Authorization": f"Bearer {t}"}
        c.put(f"/api/users/{me['id']}", headers=h, json={"email": ADMIN, "name": "CI admin", "nickname": "ci"})
        c.put(f"/api/users/{me['id']}/auth", headers=h,
              json={"type": "password", "current": "changeme", "secret": ADMIN_PW}).raise_for_status()
        return token(c, ADMIN, ADMIN_PW) or sys.exit("setup-npm: could not sign in after changing the default")
    if info.get("setup") is False:
        say("NPM reports setup=false; creating the first user")
        r = c.post("/api/users", json={"name": "CI admin", "nickname": "ci", "email": ADMIN, "roles": ["admin"],
                                       "is_disabled": False, "auth": {"type": "password", "secret": ADMIN_PW}})
        say(f"first-user set-up answered HTTP {r.status_code}")
        t = token(c, ADMIN, ADMIN_PW)
        if t:
            return t
    sys.exit("setup-npm: no way to the first admin account worked")


def make_ca():
    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ProxyKeep CI"),
                      x509.NameAttribute(NameOID.COMMON_NAME, "ProxyKeep CI CA")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    return cert, key


def make_leaf(ca_cert, ca_key, days: float):
    now = datetime.now(UTC).replace(microsecond=0)
    key = ec.generate_private_key(ec.SECP256R1())
    names = ["*.example.org", "example.org"]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier("2.23.140.1.2.1"),
                                                                            None)]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert, key_pem


def pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def upload(c: httpx.Client, h: dict, name: str, cert, key_pem: bytes, chain: bytes) -> int:
    r = c.post("/api/nginx/certificates", headers=h, json={"provider": "other", "nice_name": name})
    say(f"create certificate {name}: HTTP {r.status_code}")
    r.raise_for_status()
    cid = r.json()["id"]
    files = {"certificate": ("cert.pem", pem(cert), "application/x-pem-file"),
             "certificate_key": ("key.pem", key_pem, "application/x-pem-file"),
             "intermediate_certificate": ("chain.pem", chain, "application/x-pem-file")}
    r = c.post(f"/api/nginx/certificates/{cid}/upload", headers=h, files=files)
    say(f"upload certificate {name}: HTTP {r.status_code}")      # the answer holds the key: never printed
    r.raise_for_status()
    return cid


def redirection_host(c: httpx.Client, h: dict, domain: str, cert_id: int) -> int:
    body = {"domain_names": [domain], "forward_scheme": "https", "forward_http_code": 301,
            "forward_domain_name": "example.org", "preserve_path": True, "certificate_id": cert_id,
            "ssl_forced": False, "block_exploits": False, "advanced_config": "", "http2_support": False}
    r = c.post("/api/nginx/redirection-hosts", headers=h, json=body)
    say(f"create redirection host {domain}: HTTP {r.status_code}")
    if r.status_code >= 300:
        say(f"answer: {r.text[:300]}")       # no secrets in a host answer
    r.raise_for_status()
    return r.json()["id"]


def host(c: httpx.Client, h: dict, domains: list[str], cert_id: int) -> int:
    body = {"domain_names": domains, "forward_scheme": "http", "forward_host": "192.0.2.20", "forward_port": 8080,
            "access_list_id": 0, "certificate_id": cert_id, "ssl_forced": bool(cert_id), "caching_enabled": False,
            "block_exploits": True, "advanced_config": "", "allow_websocket_upgrade": False,
            "http2_support": bool(cert_id), "hsts_enabled": False, "hsts_subdomains": False,
            "meta": {"letsencrypt_agree": False, "dns_challenge": False}, "locations": []}
    r = c.post("/api/nginx/proxy-hosts", headers=h, json=body)
    say(f"create proxy host {domains[0]}: HTTP {r.status_code}")
    if r.status_code >= 300:
        say(f"answer: {r.text[:300]}")       # no secrets in a host answer
    r.raise_for_status()
    return r.json()["id"]


def main() -> None:
    with httpx.Client(base_url=URL, timeout=60, trust_env=False, limits=NO_KEEPALIVE) as c:
        info = wait_ready(c)
        v = info.get("version", {})
        say(f"NPM {v.get('major')}.{v.get('minor')}.{v.get('revision')} up, setup={info.get('setup')}")
        h = {"Authorization": f"Bearer {admin_token(c, info)}"}

        r = c.post("/api/users", headers=h, json={"name": "ProxyKeep", "nickname": "proxykeep", "email": USER,
                                                  "roles": [], "is_disabled": False})
        say(f"create user: HTTP {r.status_code}")
        r.raise_for_status()
        uid = r.json()["id"]
        r = c.put(f"/api/users/{uid}/permissions", headers=h, json={
            "visibility": "all", "access_lists": "view", "dead_hosts": "hidden", "proxy_hosts": "manage",
            "redirection_hosts": "hidden", "streams": "hidden", "certificates": "manage"})
        say(f"set permissions: HTTP {r.status_code}")
        r.raise_for_status()
        r = c.put(f"/api/users/{uid}/auth", headers=h, json={"type": "password", "secret": USER_PW})
        say(f"set password: HTTP {r.status_code}")
        r.raise_for_status()

        ca_cert, ca_key = make_ca()
        main_cert, main_key = make_leaf(ca_cert, ca_key, 90)
        spare_cert, spare_key = make_leaf(ca_cert, ca_key, 150)
        main_id = upload(c, h, "ci-main", main_cert, main_key, pem(ca_cert))
        spare_id = upload(c, h, "ci-spare", spare_cert, spare_key, pem(ca_cert))
        short_cert, short_key = make_leaf(ca_cert, ca_key, 2 / 1440)            # two minutes
        hidden_cert, hidden_key = make_leaf(ca_cert, ca_key, 2 / 1440)
        short_id = upload(c, h, "ci-short", short_cert, short_key, pem(ca_cert))
        hidden_id = upload(c, h, "ci-short-hidden", hidden_cert, hidden_key, pem(ca_cert))
        del main_key, spare_key, short_key, hidden_key
        redirection_host(c, h, "redirect.example.org", hidden_id)

        hosts = {"app.example.org": host(c, h, ["app.example.org"], main_id),
                 "mixed.example.org": host(c, h, ["Mixed.Example.org", "www2.example.org"], main_id),
                 "plain.example.org": host(c, h, ["plain.example.org"], 0),
                 "off.example.org": host(c, h, ["off.example.org"], main_id)}
        r = c.post(f"/api/nginx/proxy-hosts/{hosts['off.example.org']}/disable", headers=h)
        say(f"disable proxy host off.example.org: HTTP {r.status_code}")
        r.raise_for_status()

        raw = c.get("/api/nginx/certificates", headers=h).json()
        for item in raw:
            say(f"certificate {item.get('nice_name')}: meta keys {sorted((item.get('meta') or {}).keys())}, "
                f"expires_on {item.get('expires_on')!r}")
        say(f"real expiry ci-main: {main_cert.not_valid_after_utc.isoformat()}")
        raw_hosts = c.get("/api/nginx/proxy-hosts", headers=h).json()
        for item in raw_hosts:
            say(f"proxy host {item.get('id')}: domain_names {item.get('domain_names')}, "
                f"nginx_online {(item.get('meta') or {}).get('nginx_online')!r}")

        with open(EXPECT, "w", encoding="utf-8") as fh:
            json.dump({"version": [v.get("major"), v.get("minor"), v.get("revision")],
                       "main_id": main_id, "spare_id": spare_id, "hosts": hosts,
                       "main_not_after": main_cert.not_valid_after_utc.isoformat(),
                       "spare_not_after": spare_cert.not_valid_after_utc.isoformat(),
                       "main_sha256": main_cert.fingerprint(hashes.SHA256()).hex().upper(),
                       "spare_sha256": spare_cert.fingerprint(hashes.SHA256()).hex().upper(),
                       "short_id": short_id, "hidden_id": hidden_id,
                       "short_not_after": max(short_cert.not_valid_after_utc,
                                              hidden_cert.not_valid_after_utc).isoformat(),
                       "ca_pem": pem(ca_cert).decode("ascii")}, fh)
        say("done")


if __name__ == "__main__":
    main()
