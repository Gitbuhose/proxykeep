# SPDX-License-Identifier: GPL-3.0-or-later
"""Upload and clean-up against a real NPM (CI job `npm-live`, prepared by setup_npm.py).
Runs after test_switch_live.py (file order).

1. Measures NPM's certificate API directly, as the non-admin user: what the upload
   answers (only the names of its fields are printed – it holds the key), which keys and
   certificates NPM refuses, whether the chain part may be left out, what the read-back
   holds, and whether that user may delete. (A key with a password is not sent: it
   crashes NPM's backend.)
2. Through the web interface: create → upload (a fullchain.pem with root in one field) →
   preview → switch two hosts → TLS probe → undo.
3. Deletes the two certificates setup_npm.py gave two minutes of validity, after they
   expired: one goes, the other is refused by NPM (a redirection host the user cannot see
   uses it).
"""

from __future__ import annotations

import json
import os
import re
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from proxykeep import config, tlsprobe
from proxykeep.providers.npm import NpmClient
from proxykeep.web.app import create_app

# Every change to a host reloads NPM's nginx, which drops idle kept-alive connections to the
# admin port (see docs/design.md): one connection per request, as in ProxyKeep.
NO_KEEPALIVE = httpx.Limits(max_keepalive_connections=0)
URL = os.environ.get("PROXYKEEP_LIVE_NPM_URL")
TLS = os.environ.get("PROXYKEEP_LIVE_NPM_TLS", "")
pytestmark = pytest.mark.skipif(not URL, reason="PROXYKEEP_LIVE_NPM_URL not set (only in the npm-live CI job)")
ORIGIN = "http://testserver"
NOW = datetime.now(UTC).replace(microsecond=0)


@pytest.fixture(scope="module")
def expect():
    with open(os.environ["PROXYKEEP_LIVE_EXPECT"], encoding="utf-8") as fh:
        return json.load(fh)


def say(text: str) -> None:
    print(f"upload-live: {text}", flush=True)


def colons(hex_upper: str) -> str:
    return ":".join(hex_upper[i:i + 2] for i in range(0, len(hex_upper), 2))


def form_token(html: str, action: str) -> str:
    m = re.search(rf'action="{re.escape(action)}"[^>]*>\s*<input type="hidden" name="csrf_token" value="([^"]*)"',
                  html)
    assert m, f"no form for {action}"
    return m.group(1)


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ProxyKeep CI upload"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn: str, key, issuer=None, issuer_key=None):
    return (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer.subject if issuer else name(cn))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None if issuer is None else 0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(issuer_key or key, hashes.SHA256()))


ROOT_KEY = ec.generate_private_key(ec.SECP256R1())
ROOT = make_ca("ProxyKeep CI upload root", ROOT_KEY)
INTER_KEY = ec.generate_private_key(ec.SECP256R1())
INTER = make_ca("ProxyKeep CI upload R1", INTER_KEY, ROOT, ROOT_KEY)


def make_leaf(key, *, days: float = 120, start: float = -1, issuer=INTER, issuer_key=INTER_KEY):
    names = ["*.example.org", "example.org"]
    return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(issuer.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW + timedelta(days=start)).not_valid_after(NOW + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(issuer_key, hashes.SHA256()))


def pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def key_pem(key, password: bytes | None = None, fmt=serialization.PrivateFormat.PKCS8) -> str:
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, fmt, enc).decode("ascii")


# --- 1. NPM's certificate API, measured -----------------------------------------------------------

def admin_free_token(c: httpx.Client) -> dict:
    r = c.post("/api/tokens", json={"identity": os.environ["PROXYKEEP_LIVE_NPM_USER"],
                                    "secret": os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"]})
    r.raise_for_status()
    return {"Authorization": f"Bearer {r.json()['token']}"}


def npm_message(r: httpx.Response) -> str:
    """The error text of a refused request (never called for a 2xx upload: that holds the key)."""
    assert r.status_code >= 400
    try:
        data = r.json()
    except ValueError:
        return "(no JSON)"
    err = data.get("error") if isinstance(data, dict) else data
    if isinstance(err, dict):                         # NPM answers both {"error": {"message": …}} …
        err = err.get("message")
    return str(err)[:160]                             # … and {"error": "…"}


def try_upload(c, h, label: str, files: dict) -> tuple[int, int]:
    r = c.post("/api/nginx/certificates", headers=h, json={"provider": "other", "nice_name": f"ci-measure-{label}"})
    assert r.status_code in (200, 201), r.status_code
    cid = r.json()["id"]
    r = c.post(f"/api/nginx/certificates/{cid}/upload", headers=h, files=files)
    if r.status_code < 300:
        fields = sorted(r.json().keys())                  # names only: the values hold the key
        say(f"{label}: upload HTTP {r.status_code}, answer fields {fields}")
    else:
        say(f"{label}: upload HTTP {r.status_code}: {npm_message(r)}")
    return cid, r.status_code


def files_for(cert_pem: str, key_text: str, chain: str | None = None, *, names: bool = True) -> dict:
    def part(field, text):
        return (f"{field}.pem", text.encode(), "application/x-pem-file") if names else (None, text.encode())
    out = {"certificate": part("certificate", cert_pem), "certificate_key": part("certificate_key", key_text)}
    if chain is not None:
        out["intermediate_certificate"] = part("intermediate_certificate", chain)
    return out


def test_measure_the_certificate_api():
    created = []
    with httpx.Client(base_url=URL, timeout=60, trust_env=False, limits=NO_KEEPALIVE) as c:
        h = admin_free_token(c)
        good = ec.generate_private_key(ec.SECP256R1())
        lf = make_leaf(good)
        cid, status = try_upload(c, h, "ok-with-chain", files_for(pem(lf), key_pem(good), pem(INTER)))
        created.append(cid)
        assert status == 200
        back = c.get(f"/api/nginx/certificates/{cid}", headers=h).json()
        meta = sorted((back.get("meta") or {}).keys())
        say(f"read-back: meta fields {meta}, domain_names {back.get('domain_names')}")
        assert "certificate_key" not in (back.get("meta") or {})
        listed = next(x for x in c.get("/api/nginx/certificates", headers=h).json() if x["id"] == cid)
        assert "certificate_key" not in (listed.get("meta") or {})

        cid, status = try_upload(c, h, "ok-without-chain-part", files_for(pem(lf), key_pem(good)))
        created.append(cid)
        say(f"measured: upload without intermediate part -> HTTP {status}")
        cid, status = try_upload(c, h, "text-parts", files_for(pem(lf), key_pem(good), names=False))
        created.append(cid)
        assert status >= 400
        cid, status = try_upload(c, h, "wrong-key", files_for(pem(lf), key_pem(ec.generate_private_key(
            ec.SECP256R1())), pem(INTER)))
        created.append(cid)
        assert status >= 400
        # Not sent again: a key with a password made NPM 2.17.1's backend wait for the passphrase,
        # crash after ~12 s ("Validation timed out") and restart, answering 502 meanwhile
        # (measured 2026-12-03, docs/design.md). ProxyKeep refuses such keys before NPM.
        expired_key = ec.generate_private_key(ec.SECP256R1())
        cid, status = try_upload(c, h, "expired", files_for(pem(make_leaf(expired_key, days=-1, start=-30)),
                                                            key_pem(expired_key), pem(INTER)))
        created.append(cid)
        assert status >= 400
        for label, key in (("rsa-2048", rsa.generate_private_key(65537, 2048)),
                           ("rsa-4096", rsa.generate_private_key(65537, 4096)),
                           ("ec-p256-sec1", ec.generate_private_key(ec.SECP256R1())),
                           ("ec-p384", ec.generate_private_key(ec.SECP384R1())),
                           ("ed25519", ed25519.Ed25519PrivateKey.generate())):
            fmt = (serialization.PrivateFormat.TraditionalOpenSSL if label.endswith("sec1")
                   else serialization.PrivateFormat.PKCS8)
            cid, status = try_upload(c, h, label, files_for(pem(make_leaf(key)), key_pem(key, fmt=fmt), pem(INTER)))
            created.append(cid)
        for cid in created:
            r = c.delete(f"/api/nginx/certificates/{cid}", headers=h)
            assert r.status_code == 200, (cid, r.status_code)
        say(f"non-admin deleted {len(created)} unused entries: HTTP 200 each")
        left = {x["id"] for x in c.get("/api/nginx/certificates", headers=h).json()}
        assert not left & set(created)


# --- 2. upload → switch → undo through the web interface -----------------------------------------

def make_client(tmp_path, expect) -> TestClient:
    ca = tmp_path / "extra-ca.pem"
    ca.write_text(expect["ca_pem"] + pem(ROOT))
    settings = config.load({
        "DATA_DIR": str(tmp_path), "NPM_URL": URL, "NPM_USER": os.environ["PROXYKEEP_LIVE_NPM_USER"],
        "NPM_PASSWORD": os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"], "DNS_PROVIDER": "none",
        "NPM_TLS_PROBE": TLS, "EXTRA_CA_FILE": str(ca)})
    app = create_app(settings, spawn=lambda work: work())
    c = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    c.headers["Origin"] = ORIGIN
    page = c.get("/setup").text
    r = c.post("/setup", data={"csrf_token": form_token(page, "/setup"), "code": app.state.pk.setup_code,
                               "name": "admin", "password": "a-good-long-password", "confirm": "a-good-long-password"})
    assert r.status_code == 303
    return c


def npm_client():
    return NpmClient(URL, os.environ["PROXYKEEP_LIVE_NPM_USER"], os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"])


def served(host_name: str) -> str:
    host, _, port = TLS.rpartition(":")
    return tlsprobe.served_sha256(host, int(port), host_name)


def test_upload_switch_undo_through_the_web(expect, tmp_path):
    c = make_client(tmp_path, expect)
    key = ec.generate_private_key(ec.SECP256R1())
    lf = make_leaf(key)
    sha = colons(lf.fingerprint(hashes.SHA256()).hex().upper())
    page = c.get("/certificates").text
    r = c.post("/certificates/upload", data={
        "csrf_token": form_token(page, "/certificates/upload"), "name": "ci-uploaded",
        "certificate": pem(lf) + pem(ROOT) + pem(INTER), "chain": "", "key": key_pem(key)})
    assert r.status_code == 303, re.sub(r"\s+", " ", r.text[r.text.find("<main"):])[:1500]
    m = re.fullmatch(r"/switch\?from=(\d+)&to=(\d+)&upload=(\d+)", r.headers["location"])
    assert m and int(m.group(1)) == expect["main_id"]
    new_id = int(m.group(2))
    say(f"uploaded through the web as #{new_id}")
    with npm_client() as npm:
        back = npm.certificate(new_id)
    assert back.chain_pem == pem(INTER) and back.certificate_pem == pem(lf)    # root left out, order fixed
    say(f"NPM's domain_names for it: {list(back.domains)}")

    preview = c.get(r.headers["location"]).text
    assert 'id="sw-uploaded"' in preview and 'id="sw-ok"' in preview
    assert "A root certificate was left out" in preview
    main = expect["main_id"]
    app_id, off_id = expect["hosts"]["app.example.org"], expect["hosts"]["off.example.org"]
    r = c.post("/switch", data={"csrf_token": form_token(preview, "/switch"), "cert_from": str(main),
                                "cert_to": str(new_id), "host": [str(app_id), str(off_id)]})
    assert r.status_code == 303
    run_page = c.get(r.headers["location"]).text
    assert "2 of 2 switched" in run_page and "without TLS probe" not in run_page
    assert served("app.example.org") == sha
    run_id = int(r.headers["location"].rsplit("/", 1)[1])
    r = c.post(f"/runs/{run_id}/undo", data={"csrf_token": form_token(run_page, f"/runs/{run_id}/undo")})
    assert r.status_code == 303 and "2 of 2 switched" in c.get(r.headers["location"]).text
    assert served("app.example.org") == colons(expect["main_sha256"])
    with npm_client() as npm:
        hosts = {h.id: h for h in npm.proxy_hosts()}
    assert hosts[app_id].certificate_id == main and hosts[off_id].certificate_id == main
    runs = c.get("/runs").text
    assert "ci-uploaded" in runs and f"Uploaded as #{new_id}." in runs
    page = c.get("/certificates").text
    assert f'action="/certificates/{new_id}/delete"' not in page                  # valid: stays


# --- 3. clean-up of expired certificates ------------------------------------------------------------

def test_delete_expired_certificates(expect, tmp_path):
    until = datetime.fromisoformat(expect["short_not_after"])
    wait = (until - datetime.now(UTC)).total_seconds() + 3
    if wait > 0:
        say(f"waiting {wait:.0f} s for the short certificates to expire")
        time.sleep(wait)
    c = make_client(tmp_path, expect)
    short, hidden = expect["short_id"], expect["hidden_id"]
    page = c.get("/certificates").text
    buttons = sorted(int(x) for x in re.findall(r'action="/certificates/(\d+)/delete"', page))
    say(f"delete buttons for {buttons}")
    assert short in buttons and hidden in buttons and expect["main_id"] not in buttons
    r = c.post(f"/certificates/{short}/delete", data={"csrf_token": form_token(page, f"/certificates/{short}/delete")})
    assert r.status_code == 303
    done = c.get(r.headers["location"]).text
    assert f"Certificate #{short} deleted." in done and f"/data/custom_ssl/npm-{short}/" in done
    page = c.get("/certificates").text
    r = c.post(f"/certificates/{hidden}/delete",
               data={"csrf_token": form_token(page, f"/certificates/{hidden}/delete")})
    assert r.status_code == 303
    refused = c.get(r.headers["location"]).text
    assert "redirection host, 404 host or stream" in refused, re.sub(r"\s+", " ", refused[refused.find("<main"):])[:800]
    with npm_client() as npm:
        ids = {x.id for x in npm.certificates()}
    assert short not in ids and hidden in ids
    say("deleted the unused expired certificate; NPM refused the one a hidden redirection host uses (HTTP 400)")
