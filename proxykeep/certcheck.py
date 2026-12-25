# SPDX-License-Identifier: GPL-3.0-or-later
"""Checks before a certificate becomes the certificate of proxy hosts (stage 2).

The chain is followed from the server certificate step by step to the certificate that
signed it – by name *and* signature – until a trust anchor signed the last one. Anchors
are the system CAs plus the certificates in EXTRA_CA_FILE (for an own CA). The order of
the chain does not matter, duplicates fall away, a self-signed root at the end is not
needed (the anchor takes its place), and certificates that belong to no step are an
error.

Whether the private key belongs to a certificate that is already in NPM cannot be
checked here (NPM never hands out the key); the TLS probe after the first host takes
that part: NPM must serve exactly the new certificate.
"""

from __future__ import annotations

import os
import ssl
import warnings
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from proxykeep import certs
from proxykeep.config import ConfigError

MAX_DEPTH = 10
MAX_STEPS = 200          # nodes of the path search: a crafted pool must not keep a page busy


@dataclass(frozen=True)
class TrustStore:
    roots: tuple[x509.Certificate, ...]
    system: int                      # how many came from the system store
    extra: int                       # how many from EXTRA_CA_FILE

    def issuers_of(self, cert: x509.Certificate) -> list[x509.Certificate]:
        return [r for r in self.roots if r.subject == cert.issuer]

    def contains(self, cert: x509.Certificate) -> bool:
        fp = cert.fingerprint(hashes.SHA256())
        return any(r.fingerprint(hashes.SHA256()) == fp for r in self.roots)


def _read_pem_file(path: str) -> list[x509.Certificate]:
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            text = fh.read(4 * 1024 * 1024)
    except OSError:
        return []
    out = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")      # old bundle entries (e.g. negative serials) only warn
        for block in certs.pem_blocks(text):
            try:
                out.append(x509.load_pem_x509_certificate(block.encode("ascii")))
            except certs.BROKEN:
                continue             # one odd entry in a system bundle must not lose the others
    return out


def system_roots() -> list[x509.Certificate]:
    """The CA bundle OpenSSL would use (honours SSL_CERT_FILE / SSL_CERT_DIR)."""
    paths = ssl.get_default_verify_paths()
    found = _read_pem_file(paths.cafile) if paths.cafile and os.path.isfile(paths.cafile) else []
    if not found and paths.capath and os.path.isdir(paths.capath):
        for name in sorted(os.listdir(paths.capath)):
            full = os.path.join(paths.capath, name)
            if os.path.isfile(full):
                found += _read_pem_file(full)
    return found


def _unique(items: list[x509.Certificate]) -> list[x509.Certificate]:
    seen, out = set(), []
    for c in items:
        fp = c.fingerprint(hashes.SHA256())
        if fp not in seen:
            seen.add(fp)
            out.append(c)
    return out


def load_trust(extra_file: str | None, *, system: list[x509.Certificate] | None = None) -> TrustStore:
    """System CAs plus EXTRA_CA_FILE. A configured file that holds no certificate is a
    configuration error (better than a switch that refuses for an unclear reason)."""
    sys_roots = _unique(system_roots() if system is None else system)
    extra: list[x509.Certificate] = []
    if extra_file:
        if not os.path.isfile(extra_file):
            raise ConfigError(f"EXTRA_CA_FILE: {extra_file} does not exist")
        extra = _unique(_read_pem_file(extra_file))
        if not extra:
            raise ConfigError(f"EXTRA_CA_FILE: no readable certificate in {extra_file}")
    return TrustStore(tuple(_unique(sys_roots + extra)), len(sys_roots), len(extra))


def _signed_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:  # noqa: BLE001 - wrong name, bad signature, unsupported key: all "not signed by"
        return False


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return cert.issuer == cert.subject           # old self-signed roots without the extension
    except certs.BROKEN:
        return False


def _can_sign(cert: x509.Certificate) -> bool:
    """A CA (basicConstraints CA:TRUE) whose key usage, if given, allows signing certificates."""
    if not _is_ca(cert):
        return False
    try:
        return bool(cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign)
    except x509.ExtensionNotFound:
        return True
    except certs.BROKEN:
        return False


# What OpenSSL's purpose "sslserver" lets an extended key usage be: serverAuth and the two
# "server gated crypto" uses of the 1990s (Netscape, Microsoft).
SERVER_USES = (x509.ExtendedKeyUsageOID.SERVER_AUTH, x509.ObjectIdentifier("2.16.840.1.113730.4.1"),
               x509.ObjectIdentifier("1.3.6.1.4.1.311.10.3.3"))
NETSCAPE_CERT_TYPE = x509.ObjectIdentifier("2.16.840.1.113730.1.1")


def _use_for_servers(cert: x509.Certificate) -> bool:
    """An extended key usage, if the certificate has one, names one of SERVER_USES."""
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return True
    return any(use in eku for use in SERVER_USES)


def ca_for_servers(cert: x509.Certificate) -> bool:
    """What OpenSSL's purpose asks of the extended key usage of a CA in a path for a
    server: if there is one, it is for servers. One that cannot be read counts as "not
    for servers". Whether the certificate is a CA at all is not looked at here."""
    try:
        return _use_for_servers(cert)
    except certs.BROKEN:
        return False


def _first_bits(der: bytes) -> int | None:
    """The first eight bits of a DER bit string, None if it is not one. OpenSSL reads a
    length in the long form too and drops the bits that are marked unused (measured). It
    also takes three forms that are refused here: bytes after the string, a constructed
    string and the long form of the tag (measured by the review; no CA writes those)."""
    if len(der) < 3 or der[0] != 0x03:
        return None
    start, length = 2, der[1]
    if length & 0x80:
        start += length & 0x7f
        length = int.from_bytes(der[2:start])
    if length < 1 or len(der) != start + length or der[start] > 7:
        return None
    if length == 1:
        return 0
    return der[start + 1] & (0xff << der[start] if length == 2 else 0xff) & 0xff


def for_servers(cert: x509.Certificate) -> bool:
    """Whether the certificate may identify a TLS server, by the rule of OpenSSL's purpose
    "sslserver" (the receiver on SSH targets applies it, and tests/test_receiver.py holds
    the two against each other): an extended key usage, if given, names serverAuth
    (anyExtendedKeyUsage alone does not pass, measured); a key usage, if given, has
    digitalSignature, keyEncipherment or keyAgreement; a Netscape certificate type, if
    given, has the bit for SSL servers. Browsers ask for more in one point that is not
    checked here: with a key usage they want digitalSignature (TLS 1.3, RFC 8446
    4.4.2.2; not measured with a browser). An extension that cannot be read counts as
    "not for servers". OpenSSL holds the extended key usage of every CA of the path
    against the same purpose; verify_chain does that ("purpose")."""
    try:
        if not _use_for_servers(cert):
            return False
        try:
            kind = _first_bits(cert.extensions.get_extension_for_oid(NETSCAPE_CERT_TYPE).value.value)
            if not (kind or 0) & 0x40:                # the bit for "SSL server"
                return False
        except x509.ExtensionNotFound:
            pass
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            return bool(ku.digital_signature or ku.key_encipherment or ku.key_agreement)
        except x509.ExtensionNotFound:
            return True
    except certs.BROKEN:
        return False


def _path_len(cert: x509.Certificate) -> int | None:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
    except (x509.ExtensionNotFound, *certs.BROKEN):
        return None


def _cn(cert: x509.Certificate) -> str:
    try:
        vals = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return str(vals[0].value) if vals else cert.subject.rfc4514_string()[:80]
    except certs.BROKEN:
        return "?"


def _expired(cert: x509.Certificate, now: datetime) -> bool:
    return not (cert.not_valid_before_utc <= now < cert.not_valid_after_utc)


@dataclass(frozen=True)
class ChainResult:
    state: str           # ok, missing, broken, foreign, untrusted, constraints, purpose, expired, unreadable
    path: tuple[str, ...] = ()       # common names from the server certificate up to the anchor
    reordered: bool = False
    root_dropped: bool = False
    certs: tuple = field(default=(), compare=False, repr=False)   # the intermediates of the path, in order


# How good a failed attempt got: the most telling one is reported.
_RANK = {"missing": 0, "untrusted": 1, "broken": 2, "constraints": 3, "purpose": 4, "expired": 5, "foreign": 6}


def verify_chain(leaf: x509.Certificate, pool: list[x509.Certificate], trust: TrustStore,
                 now: datetime | None = None) -> ChainResult:
    """Find a path leaf → intermediates (from pool) → anchor (from trust).

    Every step needs the right name, a valid signature and an issuer that may sign
    certificates (CA:TRUE, keyCertSign if key usage is given); path length constraints
    hold, and a CA with an extended key usage has one for servers (OpenSSL applies its
    purpose to every certificate of the path, the anchor included; measured). All
    candidates are tried (depth-first), so the order of the chain never decides; the
    search stops after MAX_STEPS nodes ("broken"), and every signature is checked once.
    Not checked: name constraints and policies (see docs/design.md)."""
    now = now or datetime.now(UTC)
    leaf_fp = leaf.fingerprint(hashes.SHA256())
    pool = [c for c in _unique(pool) if c.fingerprint(hashes.SHA256()) != leaf_fp]
    if trust.contains(leaf):                          # a self-signed certificate trusted on purpose
        return _finish(leaf, [leaf], leaf, pool, now)
    best: list[ChainResult] = []
    steps = [0]
    signed: dict[tuple[bytes, bytes], bool] = {}

    def signed_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
        key = (child.fingerprint(hashes.SHA256()), parent.fingerprint(hashes.SHA256()))
        if key not in signed:
            signed[key] = _signed_by(child, parent) and _can_sign(parent)
        return signed[key]

    def remember(r: ChainResult) -> None:
        if not best or _RANK[r.state] > _RANK[best[0].state]:
            best[:] = [r]

    def walk(path: list[x509.Certificate]) -> ChainResult | None:
        current = path[-1]
        names = tuple(_cn(c) for c in path)
        steps[0] += 1
        if steps[0] > MAX_STEPS:
            remember(ChainResult("broken", names))
            return None
        anchors = sorted((r for r in trust.issuers_of(current) if signed_by(current, r)),
                         key=lambda r: _expired(r, now))
        for a in anchors:
            r = _finish(leaf, path, a, pool, now)
            if r.state == "ok":
                return r
            remember(r)
        if len(path) > MAX_DEPTH:
            remember(ChainResult("broken", names))
            return None
        named = [c for c in pool if c not in path and c.subject == current.issuer]
        good = sorted((c for c in named if signed_by(current, c)), key=lambda c: _expired(c, now))
        for c in good:
            r = walk([*path, c])
            if r is not None:
                return r
        if not anchors and not good:
            if named:
                remember(ChainResult("broken", names))
            elif current.issuer == current.subject or len(path) > 1 or trust.issuers_of(current):
                remember(ChainResult("untrusted", names))
            else:
                remember(ChainResult("missing", names))
        return None

    found = walk([leaf])
    return found or best[0]


def _finish(leaf, path: list[x509.Certificate], anchor, pool, now: datetime) -> ChainResult:
    """Judge one complete path: constraints, expiry, certificates that belong nowhere."""
    issuers = path[1:] + ([anchor] if anchor is not leaf else [])
    names = tuple(_cn(c) for c in path) + ((_cn(anchor),) if anchor is not leaf else ())
    below = 0                                         # intermediates under this CA (RFC 5280 6.1.4)
    for ca in issuers:
        limit = _path_len(ca)
        if limit is not None and below > limit:
            return ChainResult("constraints", names)
        if ca.subject != ca.issuer:                   # self-issued certificates (key rollover) do not count
            below += 1
    if not all(ca_for_servers(ca) for ca in issuers):
        return ChainResult("purpose", names)
    if any(_expired(c, now) for c in issuers):
        return ChainResult("expired", names)
    used = path[1:]
    allowed = {c.subject for c in issuers}            # the leaf's own subject is not part of a chain
    unused = [c for c in pool if c not in used]
    if any(c.subject not in allowed for c in unused):
        return ChainResult("foreign", names)
    order = [c.fingerprint(hashes.SHA256()) for c in pool if c in used]
    return ChainResult("ok", names, reordered=order != [c.fingerprint(hashes.SHA256()) for c in used],
                       root_dropped=bool(unused), certs=tuple(used))


@dataclass(frozen=True)
class Problem:
    key: str                          # translation key check.<key>
    params: dict = field(default_factory=dict)


def chain_of(pem_cert: str | None, pem_chain: str | None) -> tuple[x509.Certificate | None, list[x509.Certificate]]:
    """Server certificate and the rest: further blocks in the certificate field count as chain."""
    first = certs.load_all(pem_cert)
    if not first:
        return None, []
    return first[0], first[1:] + certs.load_all(pem_chain)


def check_target(target, current, trust: TrustStore, now: datetime | None = None, *,
                 undo: bool = False) -> tuple[list[Problem], ChainResult | None]:
    """Problems that forbid switching hosts from `current` to `target` (inventory.CertView
    objects). An undo returns to the earlier certificate, so "valid longer" does not apply."""
    now = now or datetime.now(UTC)
    problems: list[Problem] = []
    if current is not None and target.npm.id == current.npm.id:
        problems.append(Problem("same"))
    if target.info is None:
        problems.append(Problem("no_pem" if target.from_npm or not target.npm.certificate_given else "unreadable"))
        return problems, None
    info = target.info
    if now < info.not_before:
        problems.append(Problem("not_yet_valid", {"date": info.not_before}))
    if now >= info.not_after:
        problems.append(Problem("expired", {"date": info.not_after}))
    if (not undo and current is not None and current.not_after is not None and current.npm.id != target.npm.id
            and info.not_after <= current.not_after):
        problems.append(Problem("shorter", {"date": info.not_after, "current": current.not_after}))
    leaf = None
    try:
        leaf, pool = chain_of(target.npm.certificate_pem, target.npm.chain_pem)
        result = verify_chain(leaf, pool, trust, now) if leaf is not None else ChainResult("unreadable")
    except Exception:  # noqa: BLE001 - an odd certificate is a problem, never a crash
        result = ChainResult("unreadable")
    if result.state != "ok":
        problems.append(Problem(f"chain_{result.state}", {"path": " → ".join(result.path)}))
    if leaf is not None and not for_servers(leaf):
        problems.append(Problem("not_server"))
    return problems, result
