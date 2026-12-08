# SPDX-License-Identifier: GPL-3.0-or-later
"""EXTRA_CA_FILE also trusts the own CA for HTTPS to NPM and AdGuard (security review, finding 5)."""

import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from proxykeep import config


def _pki(tmp_path):
    """A small CA as real ones are made (key identifiers, as Python's strict X.509 mode wants)
    and a server certificate for app.example.org. Returns the root file path."""
    now = datetime.now(UTC)
    root_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Own Test Root")])
    root = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(root_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
            .sign(root_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.org")]))
            .issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=10))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("app.example.org")]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
            .sign(root_key, hashes.SHA256()))
    (tmp_path / "root.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "srv.crt").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "srv.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
    return tmp_path / "root.pem"


def _tls_server(tmp_path):
    """A local TLS server with the certificate from _pki()."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "srv.crt", tmp_path / "srv.key")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(conn, server_side=True).close()
            except (ssl.SSLError, OSError):
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def _handshake(port, context) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw, \
            context.wrap_socket(raw, server_hostname="app.example.org"):
        pass


def test_verify_options():
    config.verify_context.cache_clear()
    context = config.load({}).npm_verify
    assert isinstance(context, ssl.SSLContext) and context.verify_mode == ssl.CERT_REQUIRED
    assert config.load({}).adguard_verify is context
    assert config.load({"NPM_TLS_VERIFY": "false", "ADGUARD_TLS_VERIFY": "false"}).npm_verify is False
    assert config.load({"ADGUARD_TLS_VERIFY": "false"}).adguard_verify is False


def test_extra_ca_is_trusted_for_the_api(tmp_path):
    config.verify_context.cache_clear()
    root = _pki(tmp_path)
    srv = _tls_server(tmp_path)
    try:
        port = srv.getsockname()[1]
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(port, ssl.create_default_context())          # system CAs only: refused
        context = config.load({"EXTRA_CA_FILE": str(root)}).npm_verify
        assert isinstance(context, ssl.SSLContext)
        _handshake(port, context)                                    # own CA: accepted, name checked
        assert config.load({"EXTRA_CA_FILE": str(root)}).adguard_verify is context
    finally:
        srv.close()


def test_unreadable_extra_ca_keeps_checking(tmp_path):
    config.verify_context.cache_clear()
    _pki(tmp_path)
    srv = _tls_server(tmp_path)
    try:
        context = config.load({"EXTRA_CA_FILE": str(tmp_path / "missing.pem")}).npm_verify
        assert isinstance(context, ssl.SSLContext) and context.verify_mode == ssl.CERT_REQUIRED
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(srv.getsockname()[1], context)
    finally:
        srv.close()


def test_system_cas_stay_trusted_with_extra_ca(tmp_path, monkeypatch):
    """With EXTRA_CA_FILE the system CAs still count: a NPM with a certificate from a "system" CA
    (here: SSL_CERT_FILE, which OpenSSL reads as its default store) must still pass."""
    config.verify_context.cache_clear()
    system_dir, own_dir = tmp_path / "system", tmp_path / "own"
    system_dir.mkdir()
    own_dir.mkdir()
    system_root = _pki(system_dir)
    own_root = _pki(own_dir)
    monkeypatch.setenv("SSL_CERT_FILE", str(system_root))
    srv = _tls_server(system_dir)
    try:
        context = config.load({"EXTRA_CA_FILE": str(own_root)}).npm_verify
        _handshake(srv.getsockname()[1], context)
    finally:
        srv.close()
        config.verify_context.cache_clear()


def test_system_cas_without_extra_ca(tmp_path, monkeypatch):
    """Without EXTRA_CA_FILE, HTTPS to NPM trusts the system store too – the store the chain
    check uses – and not httpx's own bundle (certifi), where an own CA would be missing."""
    config.verify_context.cache_clear()
    root = _pki(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", str(root))
    srv = _tls_server(tmp_path)
    try:
        context = config.load({}).npm_verify
        assert isinstance(context, ssl.SSLContext)
        _handshake(srv.getsockname()[1], context)
    finally:
        srv.close()
        config.verify_context.cache_clear()
