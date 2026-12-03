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
    state: str                       # ok, missing, broken, foreign, untrusted, expired, unreadable
    path: tuple[str, ...] = ()       # common names from the server certificate up to the anchor
    reordered: bool = False
    root_dropped: bool = False


def verify_chain(leaf: x509.Certificate, pool: list[x509.Certificate], trust: TrustStore,
                 now: datetime | None = None) -> ChainResult:
    """Follow leaf → intermediates (from pool) → anchor (from trust)."""
    now = now or datetime.now(UTC)
    leaf_fp = leaf.fingerprint(hashes.SHA256())
    pool = [c for c in _unique(pool) if c.fingerprint(hashes.SHA256()) != leaf_fp]
    path = [leaf]
    used: list[x509.Certificate] = []
    current = leaf
    anchor = None
    for _ in range(MAX_DEPTH):
        if current is leaf and trust.contains(leaf):
            anchor = leaf                             # a self-signed certificate trusted on purpose
            break
        anchors = [r for r in trust.issuers_of(current) if _signed_by(current, r)]
        if anchors:
            anchor = min(anchors, key=lambda r: _expired(r, now))
            break
        named = [c for c in pool if c not in used and c.subject == current.issuer]
        good = [c for c in named if _signed_by(current, c) and _is_ca(c)]
        if not good:
            if named:
                return ChainResult("broken", tuple(_cn(c) for c in path))
            if current.issuer == current.subject:
                return ChainResult("untrusted", tuple(_cn(c) for c in path))
            return ChainResult("missing" if len(path) == 1 else "untrusted", tuple(_cn(c) for c in path))
        nxt = min(good, key=lambda c: _expired(c, now))
        used.append(nxt)
        path.append(nxt)
        current = nxt
    else:
        return ChainResult("broken", tuple(_cn(c) for c in path))
    names = [_cn(c) for c in path] + ([_cn(anchor)] if anchor is not leaf else [])
    allowed = {c.subject for c in path} | {anchor.subject}
    unused = [c for c in pool if c not in used]
    if any(c.subject not in allowed for c in unused):
        return ChainResult("foreign", tuple(names))
    if any(_expired(c, now) for c in path[1:]) or (anchor is not leaf and _expired(anchor, now)):
        return ChainResult("expired", tuple(names))
    reordered = [c.fingerprint(hashes.SHA256()) for c in pool if c in used] != \
                [c.fingerprint(hashes.SHA256()) for c in used]
    return ChainResult("ok", tuple(names), reordered=reordered, root_dropped=bool(unused))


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
    try:
        leaf, pool = chain_of(target.npm.certificate_pem, target.npm.chain_pem)
        result = verify_chain(leaf, pool, trust, now) if leaf is not None else ChainResult("unreadable")
    except Exception:  # noqa: BLE001 - an odd certificate is a problem, never a crash
        result = ChainResult("unreadable")
    if result.state != "ok":
        problems.append(Problem(f"chain_{result.state}", {"path": " → ".join(result.path)}))
    return problems, result
