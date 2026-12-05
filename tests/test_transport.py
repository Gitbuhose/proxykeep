# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTPS for ProxyKeep itself (TLS_CERT_FILE / TLS_KEY_FILE) and the hints about plain connections."""

import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization

from proxykeep import config, transport

import certgen
from webhelp import make_client, setup_account


def _pair(tmp_path, *, days_left=90, key_kind="rsa", other_key=False, password=None, chain=True):
    cert = certgen.leaf(("proxykeep.example.org",), days_left=days_left, key=key_kind)
    cert_file, key_file = tmp_path / "tls.crt", tmp_path / "tls.key"
    cert_file.write_text(certgen.pem(cert) + (certgen.chain_pem() if chain else ""))
    key = certgen._leaf_key("ec" if other_key and key_kind == "rsa" else key_kind)
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc))
    return cert, str(cert_file), str(key_file)


# --- configuration ------------------------------------------------------------------------------

def test_tls_needs_both_files():
    with pytest.raises(config.ConfigError, match="both TLS_CERT_FILE and TLS_KEY_FILE"):
        config.load({"TLS_CERT_FILE": "/run/secrets/tls.crt"})
    with pytest.raises(config.ConfigError, match="both TLS_CERT_FILE and TLS_KEY_FILE"):
        config.load({"TLS_KEY_FILE": "/run/secrets/tls.key"})
    s = config.load({"TLS_CERT_FILE": " /a.crt ", "TLS_KEY_FILE": "/a.key"})
    assert s.tls_enabled and s.tls_cert_file == "/a.crt"
    assert not config.load({}).tls_enabled


def test_check_tls_files_accepts_a_matching_pair(tmp_path):
    cert, cert_file, key_file = _pair(tmp_path)
    info = transport.check_tls_files(cert_file, key_file)
    assert "proxykeep.example.org" in info.subject
    assert info.not_after == cert.not_valid_after_utc and not info.expired
    _, cert_file, key_file = _pair(tmp_path, key_kind="ec", chain=False)
    assert not transport.check_tls_files(cert_file, key_file).expired


def test_check_tls_files_refusals(tmp_path):
    _, cert_file, key_file = _pair(tmp_path, other_key=True)
    with pytest.raises(config.ConfigError, match="does not belong to the first certificate"):
        transport.check_tls_files(cert_file, key_file)
    _, cert_file, key_file = _pair(tmp_path, password=b"secret-pass")
    with pytest.raises(config.ConfigError, match="protected by a password"):
        transport.check_tls_files(cert_file, key_file)
    with pytest.raises(config.ConfigError, match="TLS_KEY_FILE: cannot read"):
        transport.check_tls_files(cert_file, str(tmp_path / "missing.key"))
    garbage = tmp_path / "garbage.pem"
    garbage.write_text("not a certificate")
    with pytest.raises(config.ConfigError, match="TLS_CERT_FILE holds no PEM certificate"):
        transport.check_tls_files(str(garbage), key_file)
    _, cert_file, _ = _pair(tmp_path)
    with pytest.raises(config.ConfigError, match="TLS_KEY_FILE holds no readable PEM private key"):
        transport.check_tls_files(cert_file, str(garbage))


def test_check_tls_files_refuses_a_damaged_chain(tmp_path):
    """cryptography reads the first block and stops; ssl (what uvicorn uses) refuses the file."""
    cert, cert_file, key_file = _pair(tmp_path, chain=False)
    chain = certgen.chain_pem()
    with open(cert_file, "a") as fh:
        fh.write(chain[: len(chain) // 2])
    with pytest.raises(config.ConfigError, match="cannot be loaded for TLS"):
        transport.check_tls_files(cert_file, key_file)


def test_check_tls_files_reports_expiry(tmp_path):
    _, cert_file, key_file = _pair(tmp_path, days_left=10)
    assert transport.check_tls_files(cert_file, key_file, now=datetime.now(UTC) + timedelta(days=11)).expired


# --- hints ----------------------------------------------------------------------------------------

@pytest.mark.parametrize(("host", "local"), [
    ("localhost", True), ("127.0.0.1", True), ("::1", True), ("[::1]", True), ("npm", True), ("adguard-home", True),
    ("app.localhost", True), ("npm.example.org", False), ("192.0.2.10", False), ("2001:db8::1", False),
    ("", False), (None, False), ("3232235777", False), ("NPM.Example.ORG", False),
])
def test_is_local(host, local):
    assert transport.is_local(host) is local


def _keys(**env):
    return [h.key for h in transport.hints(config.load(env))]


def test_locality():
    assert transport.locality("npm") == "container" and transport.locality("::1") == "loopback"
    assert transport.locality("nas.lan") == "network"


def test_hints():
    assert _keys() == ["transport_self_plain"]
    assert _keys(COOKIE_SECURE="true") == []                 # a TLS proxy in front is declared
    tls = {"TLS_CERT_FILE": "/a", "TLS_KEY_FILE": "/b"}
    assert _keys(**tls) == []
    assert _keys(**tls, COOKIE_SECURE="false") == ["transport_cookie_insecure"]
    assert _keys(**tls, NPM_URL="http://127.0.0.1:81", ADGUARD_URL="http://[::1]:3000") == []
    assert _keys(**tls, NPM_URL="http://npm:81", ADGUARD_URL="http://adguard:3000") == [
        "transport_npm_container", "transport_adguard_container"]
    assert _keys(**tls, NPM_URL="http://npm.example.org:81", ADGUARD_URL="http://192.0.2.53:3000") == [
        "transport_npm_plain", "transport_adguard_plain"]
    assert _keys(**tls, NPM_URL="https://npm.example.org", NPM_TLS_VERIFY="false",
                 ADGUARD_URL="https://dns.example.org", ADGUARD_TLS_VERIFY="false") == [
        "transport_npm_noverify", "transport_adguard_noverify"]
    assert _keys(**tls, NPM_URL="https://npm.example.org", ADGUARD_URL="http://dns.example.org",
                 DNS_PROVIDER="none") == []
    h = transport.hints(config.load({**tls, "NPM_URL": "http://npm.example.org:81"}))
    assert h[0] == transport.Hint("warn", "transport_npm_plain", {"host": "npm.example.org"})
    assert [h.level for h in transport.hints(config.load({**tls, "NPM_URL": "http://npm:81"}))] == ["info"]


def test_hint_for_mysql_over_the_network():
    tls = {"TLS_CERT_FILE": "/a", "TLS_KEY_FILE": "/b"}
    assert _keys(**tls, DATABASE_URL="mysql+pymysql://pk@db.example.org:3306/pk") == ["transport_db_plain"]
    assert _keys(**tls, DATABASE_URL="mysql+pymysql://pk@db.example.org:3306/pk?ssl_ca=/run/ca.pem") == []
    assert _keys(**tls, DATABASE_URL="mysql+pymysql://pk@db.example.org/pk?charset=utf8mb4&ssl_capath=/c") == []
    for query in ("charset=utf8mb4", "ssl=false", "ssl_disabled=true", "ssl_ca=/run/ca.pem&ssl_check_hostname=false",
                  "ssl_ca="):
        url = f"mysql+pymysql://pk@db.example.org/pk?{query}"
        assert _keys(**tls, DATABASE_URL=url) == ["transport_db_plain"], query
    assert _keys(**tls, DATABASE_URL="mysql+pymysql://pk@db:3306/pk") == []
    assert _keys(**tls, DATABASE_URL="mysql+pymysql://pk@/pk?unix_socket=/run/mysqld/mysqld.sock") == []
    assert _keys(**tls, DATABASE_URL="sqlite:////data/x.sqlite") == []


def _info(not_before_days, not_after_days):
    now = datetime.now(UTC)
    return transport.TlsInfo("CN=x", now + timedelta(days=not_before_days), now + timedelta(days=not_after_days),
                             not_after_days <= 0)


def test_certificate_hint():
    assert transport.certificate_hint(None) is None
    assert transport.certificate_hint(_info(-10, 90)) is None
    assert transport.certificate_hint(_info(-10, transport.SOON_DAYS + 1)) is None
    h = transport.certificate_hint(_info(-10, 5.5))
    assert (h.level, h.key, h.params["days"]) == ("warn", "tls_cert_expires_soon", 5)
    assert transport.certificate_hint(_info(-100, -1)).key == "tls_cert_expired"
    assert transport.certificate_hint(_info(-100, -1)).level == "danger"
    assert transport.certificate_hint(_info(2, 90)).key == "tls_cert_not_yet_valid"


def test_key_file_too_open(tmp_path):
    _, _, key_file = _pair(tmp_path)
    os.chmod(key_file, 0o600)
    assert not transport.key_file_too_open(key_file)
    os.chmod(key_file, 0o644)
    assert transport.key_file_too_open(key_file)
    assert not transport.key_file_too_open(str(tmp_path / "missing"))


def test_every_hint_has_texts():
    import json
    from importlib import resources
    for lang in ("en", "de"):
        texts = json.loads((resources.files("proxykeep.web") / "locales" / f"{lang}.json").read_text())
        for key in transport.LOG_TEXT:
            assert f"finding.{key}" in texts, (lang, key)


# --- pages ----------------------------------------------------------------------------------------

def test_overview_and_connection_show_plain_connections(settings_factory):
    c = make_client(settings_factory(NPM_URL="http://npm.example.org:81", NPM_USER="pk@example.org",
                                     NPM_PASSWORD="pw-123456"))
    setup_account(c)
    page = c.get("/").text
    assert "plain HTTP: password, session" in page and "NPM is reached over plain HTTP (npm.example.org)" in page
    assert 'href="/connection#transport"' in page
    page = c.get("/connection").text
    assert 'id="transport"' in page and "ProxyKeep is served over plain HTTP." in page
    assert "NPM is reached over plain HTTP (npm.example.org)" in page


def test_connection_page_with_tls_and_local_npm(settings_factory):
    c = make_client(settings_factory(TLS_CERT_FILE="/a", TLS_KEY_FILE="/b", NPM_URL="http://127.0.0.1:81",
                                     DNS_PROVIDER="none"))
    setup_account(c)
    page = c.get("/connection").text
    assert "ProxyKeep serves HTTPS itself" in page and "No connection carries passwords" in page
    assert "plain HTTP" not in c.get("/").text


def test_container_name_is_an_assumption_on_the_connection_page_only(settings_factory):
    c = make_client(settings_factory(TLS_CERT_FILE="/a", TLS_KEY_FILE="/b", NPM_URL="http://nas:81",
                                     DNS_PROVIDER="none"))
    setup_account(c)
    page = c.get("/connection").text
    assert "assumed to be a container in the same Docker network" in page
    assert "No connection carries passwords" not in page
    assert "assumed to be a container" not in c.get("/").text


def test_own_certificate_on_the_pages(settings_factory, tmp_path):
    _, cert_file, key_file = _pair(tmp_path, days_left=5)
    c = make_client(settings_factory(TLS_CERT_FILE=cert_file, TLS_KEY_FILE=key_file, DNS_PROVIDER="none"))
    setup_account(c)
    assert "own certificate (TLS_CERT_FILE) expires in 4 days" in c.get("/").text \
        or "own certificate (TLS_CERT_FILE) expires in 5 days" in c.get("/").text
    page = c.get("/connection").text
    assert "Certificate: CN=proxykeep.example.org, valid until" in page
    assert "expires in" in page


# --- the real server --------------------------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _env(tmp_path, **extra) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TLS_", "PROXYKEEP_", "NPM_", "ADGUARD_"))}
    env.update({"DATA_DIR": str(tmp_path), "LISTEN_HOST": "127.0.0.1", "DNS_PROVIDER": "none",
                "PYTHONDONTWRITEBYTECODE": "1"}, **extra)
    return env


def _healthcheck(env) -> int:
    return subprocess.run([sys.executable, "-m", "proxykeep", "healthcheck"], env=env, capture_output=True,
                          timeout=10).returncode


def test_serve_https_and_healthcheck(tmp_path):
    cert, cert_file, key_file = _pair(tmp_path, days_left=10)
    os.chmod(key_file, 0o644)
    port = str(_free_port())
    env = _env(tmp_path, LISTEN_PORT=port, TLS_CERT_FILE=cert_file, TLS_KEY_FILE=key_file)
    server = subprocess.Popen([sys.executable, "-m", "proxykeep", "serve"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(100):
            if _healthcheck(env) == 0:
                break
            time.sleep(0.2)
        else:
            pytest.fail("no healthy HTTPS server")
        plain = {k: v for k, v in env.items() if k != "TLS_CERT_FILE"}
        assert _healthcheck(plain) == 1                      # the port speaks TLS only
        served = ssl.get_server_certificate(("127.0.0.1", int(port)))
        der = ssl.PEM_cert_to_DER_cert(served)
        assert der == cert.public_bytes(serialization.Encoding.DER)
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=context)).open(
                f"https://127.0.0.1:{port}/setup", timeout=5) as resp:
            cookies = resp.headers.get_all("Set-Cookie")
        assert cookies and all("; Secure" in c or "; secure" in c for c in cookies), cookies
    finally:
        server.terminate()
        out, _ = server.communicate(timeout=10)
    assert "serving HTTPS with the certificate for CN=proxykeep.example.org" in out
    assert "the certificate in TLS_CERT_FILE expires in 9 days" in out
    assert "TLS_KEY_FILE is readable for every user of the host" in out
    assert "ProxyKeep is served over plain HTTP" not in out
    assert "BEGIN" not in out                                # no key or certificate in the log


def test_serve_refuses_a_wrong_pair(tmp_path):
    _, cert_file, key_file = _pair(tmp_path, other_key=True)
    env = _env(tmp_path, LISTEN_PORT=str(_free_port()), TLS_CERT_FILE=cert_file, TLS_KEY_FILE=key_file)
    r = subprocess.run([sys.executable, "-m", "proxykeep", "serve"], env=env, capture_output=True, text=True,
                       timeout=30)
    assert r.returncode == 2
    assert "configuration error: TLS_KEY_FILE does not belong to the first certificate" in r.stderr


def test_serve_warns_about_plain_http(tmp_path):
    port = str(_free_port())
    env = _env(tmp_path, LISTEN_PORT=port, NPM_URL="http://npm.example.org:81", DNS_PROVIDER="adguard",
               ADGUARD_URL="http://adguard:3000")
    server = subprocess.Popen([sys.executable, "-m", "proxykeep", "serve"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(100):
            if _healthcheck(env) == 0:
                break
            time.sleep(0.2)
        else:
            pytest.fail("no healthy server")
    finally:
        server.terminate()
        out, _ = server.communicate(timeout=10)
    assert "WARNING proxykeep: ProxyKeep is served over plain HTTP" in out
    assert "WARNING proxykeep: NPM is reached over plain HTTP at npm.example.org" in out
    assert "INFO proxykeep: AdGuard is reached over plain HTTP at adguard, assumed to be a container" in out
