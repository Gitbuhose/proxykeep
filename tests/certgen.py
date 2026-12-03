# SPDX-License-Identifier: GPL-3.0-or-later
"""Test certificates, made during the test run by a CA of our own (never checked in).
Keys stay in memory."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

DV = "2.23.140.1.2.1"
OV = "2.23.140.1.2.2"


def _name(cn: str, org: str | None = None) -> x509.Name:
    parts = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        parts.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(parts)


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@lru_cache(maxsize=1)
def ca() -> tuple[x509.Certificate, x509.Certificate, ec.EllipticCurvePrivateKey]:
    """(root, intermediate, intermediate key)."""
    now = datetime.now(UTC)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = _name("Test Root CA", "ProxyKeep Tests")
    root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
            .public_key(root_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=3650)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .sign(root_key, hashes.SHA256()))
    int_key = ec.generate_private_key(ec.SECP256R1())
    inter = (x509.CertificateBuilder().subject_name(_name("Test DV CA R1", "ProxyKeep Tests"))
             .issuer_name(root_name).public_key(int_key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - timedelta(days=3000)).not_valid_after(now + timedelta(days=3000))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .sign(root_key, hashes.SHA256()))
    return root, inter, int_key


@lru_cache(maxsize=4)
def _leaf_key(kind: str):
    return rsa.generate_private_key(65537, 2048) if kind == "rsa" else ec.generate_private_key(ec.SECP256R1())


def leaf(names=("*.example.org", "example.org"), *, days_left: float = 90, days_valid: float = 199,
         policy: str | None = DV, key: str = "rsa", self_signed: bool = False) -> x509.Certificate:
    now = datetime.now(UTC)
    not_after = (now + timedelta(days=days_left)).replace(microsecond=0)
    _root, inter, int_key = ca()
    k = _leaf_key(key)
    b = (x509.CertificateBuilder().subject_name(_name(names[0] if names else "unnamed"))
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(not_after - timedelta(days=days_valid)).not_valid_after(not_after))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
    if policy:
        b = b.add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(policy), None)]),
                            critical=False)
    if self_signed:
        return b.issuer_name(_name(names[0] if names else "unnamed")).sign(k, hashes.SHA256())
    return b.issuer_name(inter.subject).sign(int_key, hashes.SHA256())


def chain_pem() -> str:
    return pem(ca()[1])


def key_pem(kind: str = "rsa", fmt: str = "pkcs8") -> str:
    """The private key leaf() uses for `kind`, as PEM (pkcs8 or traditional)."""
    form = serialization.PrivateFormat.PKCS8 if fmt == "pkcs8" else serialization.PrivateFormat.TraditionalOpenSSL
    return _leaf_key(kind).private_bytes(serialization.Encoding.PEM, form, serialization.NoEncryption()).decode()


def root_pem() -> str:
    return pem(ca()[0])
