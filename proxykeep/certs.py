# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the public part of a certificate: validity, names, issuer, validation level, key,
fingerprint, and whether the chain belongs to it.

Only public PEM data comes in here (NPM's `meta.certificate` and
`meta.intermediate_certificate`). The expiry is always taken from the certificate, never
from NPM's `expires_on`, which is measured one hour off.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

WARN_DAYS = 30          # yellow below this many days
CRITICAL_DAYS = 14      # red below this many days

# CA/Browser Forum policy identifiers
LEVELS = {"2.23.140.1.2.1": "DV", "2.23.140.1.2.2": "OV", "2.23.140.1.2.3": "IV", "2.23.140.1.1": "EV"}

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
# What cryptography may raise for a certificate it cannot handle (unknown key type or
# curve, a duplicate extension, bad encoding). One odd certificate must not break a page.
BROKEN = (ValueError, TypeError, UnsupportedAlgorithm, x509.DuplicateExtension, x509.UnsupportedGeneralNameType,
          x509.InvalidVersion)


@dataclass(frozen=True)
class CertInfo:
    subject_cn: str
    names: tuple[str, ...]          # DNS names from subjectAltName, lower case
    issuer: str                     # "O · CN"
    not_before: datetime            # UTC, aware
    not_after: datetime             # UTC, aware
    sha256: str                     # "AB:CD:..."
    level: str | None               # DV, OV, IV, EV or None
    key: str                        # "RSA 2048", "EC P-256", ...
    self_signed: bool

    def days_left(self, now: datetime | None = None) -> int:
        """Whole days until expiry, rounded down; negative once expired."""
        now = now or datetime.now(UTC)
        return math.floor((self.not_after - now).total_seconds() / 86400)

    def expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) >= self.not_after

    def covers(self, domain: str) -> bool:
        return any(name_matches(n, domain) for n in self.names)


def light(days: int) -> str:
    """Traffic light for days left: ok, warn or danger."""
    if days < CRITICAL_DAYS:
        return "danger"
    if days < WARN_DAYS:
        return "warn"
    return "ok"


def name_matches(pattern: str, domain: str) -> bool:
    """TLS name matching: exact, or a wildcard for exactly one label (`*.example.org`
    covers `a.example.org`, neither `example.org` nor `a.b.example.org`)."""
    pattern, domain = pattern.lower().rstrip("."), domain.lower().rstrip(".")
    if pattern == domain:
        return True
    if pattern.startswith("*."):
        head, _, rest = domain.partition(".")
        return bool(head) and rest == pattern[2:]
    return False


def pem_blocks(text: str | None) -> list[str]:
    """Only the certificate blocks of a PEM text; anything else (a private key) is dropped."""
    return PEM_RE.findall(text) if isinstance(text, str) else []


def _load_all(pem: str | None) -> list[x509.Certificate]:
    """All certificates of a PEM text, or [] if any block cannot be read."""
    out = []
    for block in pem_blocks(pem):
        try:
            out.append(x509.load_pem_x509_certificate(block.encode("ascii")))
        except BROKEN:
            return []
    return out


def _attr(name: x509.Name, oid) -> str:
    vals = name.get_attributes_for_oid(oid)
    return str(vals[0].value) if vals else ""


def _key_text(cert: x509.Certificate) -> str:
    try:
        key = cert.public_key()
    except BROKEN:                          # unsupported key types
        return "?"
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"secp256r1": "EC P-256", "secp384r1": "EC P-384", "secp521r1": "EC P-521"}.get(
            key.curve.name, f"EC {key.curve.name}")
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}"
    return "?"


def info(cert: x509.Certificate) -> CertInfo:
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names = tuple(dict.fromkeys(n.lower().rstrip(".") for n in san.get_values_for_type(x509.DNSName)))
    except x509.ExtensionNotFound:
        names = ()
    level = None
    try:
        for policy in cert.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES).value:
            level = level or LEVELS.get(policy.policy_identifier.dotted_string)
    except x509.ExtensionNotFound:
        pass
    issuer = " · ".join(p for p in (_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
                                    _attr(cert.issuer, NameOID.COMMON_NAME)) if p)
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    return CertInfo(
        subject_cn=_attr(cert.subject, NameOID.COMMON_NAME),
        names=names,
        issuer=issuer,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        sha256=":".join(fp[i:i + 2] for i in range(0, len(fp), 2)),
        level=level,
        key=_key_text(cert),
        self_signed=cert.issuer == cert.subject,
    )


def read(pem: str | None) -> CertInfo | None:
    """The first certificate in a PEM text; None if there is none or it cannot be read."""
    certs = _load_all(pem)
    if not certs:
        return None
    try:
        return info(certs[0])
    except BROKEN:
        return None


def chain_state(cert_pem: str | None, chain_pem: str | None) -> tuple[str, int]:
    """(state, number of certificates in the chain). state: missing, ok, mismatch,
    unreadable. "ok" means every certificate was issued by the next one in line (by
    name; signatures are not checked here). Certificates appended to the leaf in the
    certificate field count as chain too; a chain that repeats the leaf is fine."""
    leaf = _load_all(cert_pem)
    chain = _load_all(chain_pem)
    if not pem_blocks(chain_pem):
        if (not chain_pem or not chain_pem.strip()) and len(leaf) > 1:
            chain = leaf[1:]                 # full chain in the certificate field
        elif not chain_pem or not chain_pem.strip():
            return "missing", 0
    if not chain:
        return "unreadable", 0
    if not leaf:
        return "unreadable", len(chain)
    if chain[0] == leaf[0]:
        chain = chain[1:]
        if not chain:
            return "missing", 0
    line = [leaf[0], *chain]
    for child, parent in zip(line, line[1:], strict=False):
        if child.issuer != parent.subject:
            return "mismatch", len(chain)
    return "ok", len(chain)
