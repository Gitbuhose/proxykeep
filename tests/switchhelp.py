# SPDX-License-Identifier: GPL-3.0-or-later
"""Helpers for the switch tests: a trust store with the test root and a TLS probe that
answers from the fake NPM's state (which certificate a host name is on right now)."""

from __future__ import annotations

from cryptography import x509

from proxykeep import certs
from proxykeep.certcheck import TrustStore
from proxykeep.tlsprobe import ProbeError, fingerprint

from certgen import ca


def trust(*extra: x509.Certificate) -> TrustStore:
    return TrustStore((ca()[0], *extra), 1, len(extra))


def served(npm, name: str) -> str | None:
    """SHA-256 of the certificate NPM would serve for `name`, None if no enabled host has it."""
    for h in npm.hosts:
        if h["enabled"] and name in [d.lower() for d in h["domain_names"]]:
            c = next((c for c in npm.certs if c["id"] == h["certificate_id"]), None)
            if c is None:
                return None
            loaded = certs.load_all(c["meta"]["certificate"])
            from cryptography.hazmat.primitives.serialization import Encoding
            return fingerprint(loaded[0].public_bytes(Encoding.DER))
    return None


class FakeProbe:
    """Records every probe; `lag` probes still see `stale` (e.g. nginx not reloaded yet),
    `error` raises ProbeError(kind) instead."""

    def __init__(self, npm, *, lag: int = 0, stale: str = "00", error: str | None = None):
        self.npm, self.lag, self.stale, self.error = npm, lag, stale, error
        self.calls: list[tuple[str, int, str]] = []

    def __call__(self, host: str, port: int, name: str) -> str:
        self.calls.append((host, port, name))
        if self.error:
            raise ProbeError(self.error)
        if self.lag > 0:
            self.lag -= 1
            return self.stale
        sha = served(self.npm, name)
        if sha is None:
            raise ProbeError("tls")
        return sha
