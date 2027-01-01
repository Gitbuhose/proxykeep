# SPDX-License-Identifier: GPL-3.0-or-later
"""What lies on the disk for agents: waiting parcels, and the identity of the agents' port.

A parcel (chain and key for one target) waits until the target asks for it, perhaps for days
and over a restart. It is encrypted so that ProxyKeep itself cannot open it before that:

- Pairing makes an X25519 key pair per target. The public half encrypts parcels (HPKE, RFC
  9180). The private half is kept only encrypted with a key derived from the target's token.
- The token is made on the target and stays there; ProxyKeep keeps its SHA-256. It comes along
  with each request, and only then a parcel can be opened.

So a copy of /data and of the database opens no parcel. The token has 256 random bits, so HKDF
without stretching is enough.

The identity is a self-signed certificate with its key (EC P-256). Agents know its SHA-256 from
the set-up line and talk to nobody else. Its key lies here unencrypted, like a TLS key file:
whoever has a copy of it *and* sits between ProxyKeep and a target could pose as ProxyKeep and
be given that target's token.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from proxykeep.privdir import EXISTS, LOCKED, MISSING, UNREADABLE, KeyStoreError, PrivateDir
from proxykeep.secret import Secret

SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
MAX_PARCEL = 128 * 1024         # sshpush.limits_problem allows 64 KiB of PEM
IDENTITY = "identity.pem"
IDENTITY_DAYS = 365 * 50        # agents compare the fingerprint, nobody looks at the date
PARCEL_RE = re.compile(r"parcel-([0-9]{1,18})\.bin")


@dataclass(frozen=True)
class Identity:
    path: str                   # certificate and key in one PEM file
    sha256: str                 # of the certificate (DER), hex: what an agent compares
    key_pin: str                # of the public key, base64: for curl --pinnedpubkey


def _wrap_key(token: str) -> ChaCha20Poly1305:
    return ChaCha20Poly1305(HKDF(hashes.SHA256(), 32, None, b"proxykeep agent wrap v1").derive(token.encode("utf-8")))


def _info(target_id: int, delivery_id: int, sha256: str) -> bytes:
    """Ties a parcel to its place: one put in the place of another does not open."""
    return f"proxykeep agent parcel v1|{target_id}|{delivery_id}|{sha256}".encode()


def new_pair(token: str, target_id: int) -> tuple[str, str]:
    """(public half, private half encrypted with the token), both hex."""
    key = x25519.X25519PrivateKey.generate()
    public, nonce = key.public_key().public_bytes_raw(), os.urandom(12)
    sealed = _wrap_key(token).encrypt(nonce, key.private_bytes_raw(), f"{target_id}|".encode() + public)
    return public.hex(), (nonce + sealed).hex()


class Vault(PrivateDir):
    def __init__(self, data_dir: str):
        super().__init__(Path(data_dir) / "agents", MAX_PARCEL)

    def _parcel(self, delivery_id: int) -> Path:
        return self._dir / f"parcel-{int(delivery_id)}.bin"

    def put(self, target_id: int, delivery_id: int, sha256: str, public_key: str, payload: Secret) -> None:
        public = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
        data = SUITE.encrypt(payload.reveal().encode("utf-8"), public, _info(target_id, delivery_id, sha256))
        # the row is new, so a file of its name can only be left from a database since restored
        self._write(self._parcel(delivery_id), data, f"parcel-{delivery_id}", replace=True)

    def open(self, target_id: int, delivery_id: int, sha256: str, public_key: str, wrapped_key: str,
             token: str) -> Secret:
        """KeyStoreError: missing, unreadable, or locked (another token, or damaged)."""
        name = f"parcel-{delivery_id}"
        data = self._read(self._parcel(delivery_id), name)
        try:
            public, wrapped = bytes.fromhex(public_key), bytes.fromhex(wrapped_key)
            raw = _wrap_key(token).decrypt(wrapped[:12], wrapped[12:], f"{target_id}|".encode() + public)
            key = x25519.X25519PrivateKey.from_private_bytes(raw)
            return Secret(SUITE.decrypt(data, key, _info(target_id, delivery_id, sha256)).decode("utf-8"))
        except (InvalidTag, ValueError):
            raise KeyStoreError(LOCKED, name) from None

    def drop(self, delivery_id: int) -> None:
        self._delete(self._parcel(delivery_id).name, f"parcel-{delivery_id}")

    def parcels(self) -> list[int]:
        try:
            return sorted(int(m.group(1)) for n in os.listdir(self._dir) if (m := PARCEL_RE.fullmatch(n)))
        except FileNotFoundError:
            return []

    def age(self, delivery_id: int) -> timedelta:
        """Since the parcel was written; none at all if it is gone."""
        try:
            return timedelta(seconds=time.time() - self._parcel(delivery_id).lstat().st_mtime)
        except OSError:
            return timedelta(0)

    def identity(self, *, make: bool = True) -> Identity:
        """Made on first use, if `make`. If it is lost, every agent refuses ProxyKeep and has to be set up
        again, so an unreadable one is an error and never replaced."""
        path = self._dir / IDENTITY
        for _ in range(2):
            try:
                data = self._read(path, "identity")
            except KeyStoreError as exc:
                if exc.code != MISSING or not make:
                    raise
            else:
                return self._identity(path, data)
            try:
                self._write(path, _new_identity(), "identity")
            except KeyStoreError as exc:
                if exc.code != EXISTS:
                    raise
        raise KeyStoreError(MISSING, "identity")

    @staticmethod
    def _identity(path: Path, data: bytes) -> Identity:
        try:
            cert = x509.load_pem_x509_certificate(data)
            key = serialization.load_pem_private_key(data, password=None)
        except (ValueError, TypeError):
            raise KeyStoreError(UNREADABLE, "identity") from None
        spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        if key.public_key() != cert.public_key():
            raise KeyStoreError(UNREADABLE, "identity")
        return Identity(str(path), hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
                        base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii"))


def _new_identity() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ProxyKeep agents")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=IDENTITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
