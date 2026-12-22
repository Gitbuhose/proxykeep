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


def key_usage(*on: str) -> x509.KeyUsage:
    """A key usage extension with only the named bits set."""
    bits = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
            "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{b: b in on for b in bits})


ANY_EKU = x509.ObjectIdentifier("2.5.29.37.0")
SERVER, CLIENT = x509.ExtendedKeyUsageOID.SERVER_AUTH, x509.ExtendedKeyUsageOID.CLIENT_AUTH
# (label, extended key usage or None, key usage bits or None, a client takes it as a server's)
USES = [
    ("neither", None, None, True),
    ("eku server", [SERVER], None, True),
    ("eku server and client", [SERVER, CLIENT], None, True),
    ("eku client", [CLIENT], None, False),
    ("eku any", [ANY_EKU], None, False),
    ("eku any and client", [ANY_EKU, CLIENT], None, False),
    ("eku netscape sgc", [x509.ObjectIdentifier("2.16.840.1.113730.4.1")], None, True),
    ("eku microsoft sgc", [x509.ObjectIdentifier("1.3.6.1.4.1.311.10.3.3")], None, True),
    ("ku signature", None, ("digital_signature",), True),
    ("ku key encipherment", None, ("key_encipherment",), True),
    ("ku key agreement", None, ("key_agreement",), True),
    ("ku content commitment", None, ("content_commitment",), False),
    ("ku data encipherment", None, ("data_encipherment",), False),
    ("ku crl sign", None, ("crl_sign",), False),
    ("ku signature, eku client", [CLIENT], ("digital_signature",), False),
    ("ku crl sign, eku server", [SERVER], ("crl_sign",), False),
]


# Netscape certificate types as DER bit strings, and whether OpenSSL takes a certificate
# that carries one as a server's.
NS_TYPES = [
    ("ns client", bytes.fromhex("03020780"), False),
    ("ns server", bytes.fromhex("03020640"), True),
    ("ns server and client", bytes.fromhex("030206c0"), True),
    ("ns email", bytes.fromhex("03020520"), False),
    ("ns server, long length", bytes.fromhex("0381020640"), True),
    ("ns server among the unused bits", bytes.fromhex("03020740"), False),
    ("ns server, unused bits in a second byte", bytes.fromhex("0303074080"), True),
]


# Every row of both tables as (label, eku, ku, ns, expected).
PURPOSES = [(label, eku, ku, None, ok) for label, eku, ku, ok in USES] + \
           [(label, None, None, ns, ok) for label, ns, ok in NS_TYPES]


def used_leaf(eku, ku, *, ns: bytes | None = None, **kw) -> x509.Certificate:
    """leaf() with an extended key usage, a key usage (one row of USES) and/or a Netscape
    certificate type (one row of NS_TYPES)."""
    extra = []
    if eku is not None:
        extra.append(x509.ExtendedKeyUsage(eku))
    if ku is not None:
        extra.append(key_usage(*ku))
    if ns is not None:
        extra.append(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.16.840.1.113730.1.1"), ns))
    return leaf(extensions=tuple(extra), **kw)


def leaf(names=("*.example.org", "example.org"), *, days_left: float = 90, days_valid: float = 199,
         policy: str | None = DV, key: str = "rsa", self_signed: bool = False,
         extensions: tuple = ()) -> x509.Certificate:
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
    for ext in extensions:
        b = b.add_extension(ext, critical=False)
    if self_signed:
        return b.issuer_name(_name(names[0] if names else "unnamed")).sign(k, hashes.SHA256())
    return b.issuer_name(inter.subject).sign(int_key, hashes.SHA256())


# Extended key usages of a CA in the path, and whether OpenSSL then still takes the path
# for a server.
CA_USES = [
    ("none", None, True),
    ("server", [SERVER], True),
    ("server and client", [SERVER, CLIENT], True),
    ("netscape sgc", [x509.ObjectIdentifier("2.16.840.1.113730.4.1")], True),
    ("client", [CLIENT], False),
    ("any", [ANY_EKU], False),
    ("ocsp", [x509.ExtendedKeyUsageOID.OCSP_SIGNING], False),
]


def used_chain(eku, at: str, *, names=("app.example.org",),
               key: str = "rsa") -> tuple[x509.Certificate, x509.Certificate, x509.Certificate]:
    """(leaf, intermediate, root) of a path of its own. The leaf is one for servers (key of
    key_pem(key)); the CA named by `at` ("inter" or "root") has the extended key usage."""
    now = datetime.now(UTC)

    def made(cn, public, signer_name, signer_key, extensions, days):
        b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(signer_name).public_key(public)
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days)))
        for ext, critical in extensions:
            b = b.add_extension(ext, critical=critical)
        return b.sign(signer_key, hashes.SHA256())

    def ca_extensions(here):
        use = [(x509.ExtendedKeyUsage(eku), False)] if eku is not None and at == here else []
        return [(x509.BasicConstraints(ca=True, path_length=None), True), *use]

    root_key, inter_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root = made("Purpose Root", root_key.public_key(), _name("Purpose Root"), root_key, ca_extensions("root"), 3000)
    inter = made("Purpose CA", inter_key.public_key(), root.subject, root_key, ca_extensions("inter"), 2000)
    leaf_ext = [(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False),
                (x509.ExtendedKeyUsage([SERVER]), False), (key_usage("digital_signature"), True)]
    return made(names[0], _leaf_key(key).public_key(), inter.subject, inter_key, leaf_ext, 90), inter, root


def chain_pem() -> str:
    return pem(ca()[1])


def key_pem(kind: str = "rsa", fmt: str = "pkcs8") -> str:
    """The private key leaf() uses for `kind`, as PEM (pkcs8 or traditional)."""
    form = serialization.PrivateFormat.PKCS8 if fmt == "pkcs8" else serialization.PrivateFormat.TraditionalOpenSSL
    return _leaf_key(kind).private_bytes(serialization.Encoding.PEM, form, serialization.NoEncryption()).decode()


def root_pem() -> str:
    return pem(ca()[0])
