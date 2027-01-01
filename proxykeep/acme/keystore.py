# SPDX-License-Identifier: GPL-3.0-or-later
"""The two kinds of private keys that must outlive a request (docs/design.md, stage 4):
the ACME account key and the certificate key of a running order.

They lie under `<DATA_DIR>/acme/` (mode 700, files 600) as PEM, encrypted with
ACME_KEY_SECRET, which lives outside /data: a copy of /data or of its backup holds no
usable key. The password of each file is derived from the secret *and the file's name*, so
a file put in the place of another cannot be read. A key file is never lost: a key that
exists may be bound to an account or to an order already sent. Only `replace_account` puts
another one in its place, and it keeps the old file beside it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from proxykeep.acme import jws
from proxykeep.acme.client import AcmeError, checked_url
from proxykeep.config import DOMAIN_RE
from proxykeep.privdir import (  # noqa: F401 - the codes belong to this module's errors
    EXISTS,
    LOCKED,
    MAX_FILE,
    MISSING,
    UNREADABLE,
    UNWRITABLE,
    KeyStoreError,
    PrivateDir,
)
from proxykeep.secret import Secret

log = logging.getLogger("proxykeep.acme")

NAME_RE = re.compile(r"(account|order)-[a-z0-9]{1,40}")
ORDER_KEY_BITS = 2048        # RSA: what every SSH receiver and the measured CA take

def account_name(directory: str) -> str:
    """One account per CA: another ACME_DIRECTORY gets a key of its own."""
    return "account-" + hashlib.sha256(directory.encode("utf-8")).hexdigest()[:24]


class KeyStore(PrivateDir):
    def __init__(self, data_dir: str, secret: str):
        super().__init__(Path(data_dir) / "acme")
        self._secret = secret.encode("utf-8")

    def __repr__(self) -> str:
        return f"KeyStore({str(self._dir)!r})"

    def _password(self, name: str) -> bytes:
        return hmac.new(self._secret, f"proxykeep acme key v1:{name}".encode(), hashlib.sha256).hexdigest().encode()

    def _path(self, name: str, suffix: str) -> Path:
        if not NAME_RE.fullmatch(name):
            raise ValueError("bad key name")
        return self._dir / f"{name}{suffix}"

    # --- keys ---------------------------------------------------------------------------

    def _create(self, name: str, key, *, replace: bool = False) -> None:
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(self._password(name)))
        self._write(self._path(name, ".pem"), pem, name, replace=replace)

    def _load(self, name: str, kind):
        data = self._read(self._path(name, ".pem"), name)
        if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in data:
            raise KeyStoreError(UNREADABLE, name)
        try:
            key = serialization.load_pem_private_key(data, password=self._password(name))
        except Exception:  # noqa: BLE001 - a wrong secret and a damaged file look the same
            raise KeyStoreError(LOCKED, name) from None
        if not isinstance(key, kind):
            raise KeyStoreError(UNREADABLE, name)
        return key

    def create_account(self, directory: str) -> ec.EllipticCurvePrivateKey:
        key = ec.generate_private_key(ec.SECP256R1())
        self._create(account_name(directory), key)
        return key

    def account(self, directory: str) -> jws.AccountKey:
        key = self._load(account_name(directory), jws.AccountKey)
        if not jws.usable(key):
            raise KeyStoreError(UNREADABLE, account_name(directory))
        return key

    def replace_account(self, directory: str, key: jws.AccountKey) -> str | None:
        """Put the key of an account made elsewhere in place. A key that is there stays beside
        it, encrypted as it was; returns the name of that file (renamed back it works again).
        A stop in between leaves the old key in place."""
        name = account_name(directory)
        path, kept = self._path(name, ".pem"), None
        try:
            if path.exists():
                kept = f"{path.name}.old-{datetime.now(UTC):%Y%m%dT%H%M%S}-{secrets.token_hex(2)}"
                os.link(path, path.with_name(kept), follow_symlinks=False)
        except OSError as exc:
            log.error("cannot keep the old key %s (%s)", path, exc.strerror)
            raise KeyStoreError(UNWRITABLE, name) from None
        try:
            self._create(name, key, replace=kept is not None)
        except KeyStoreError:
            if kept is None:
                raise
            if path.samefile(path.with_name(kept)):        # nothing was replaced
                path.with_name(kept).unlink(missing_ok=True)
                raise
            log.warning("the new key %s is in place, but the folder could not be synced", path)
        return kept

    def create_order(self, order: str) -> rsa.RSAPrivateKey:
        key = rsa.generate_private_key(65537, ORDER_KEY_BITS)
        self._create(f"order-{order}", key)
        return key

    def order(self, order: str) -> rsa.RSAPrivateKey:
        return self._load(f"order-{order}", rsa.RSAPrivateKey)

    def delete_order(self, order: str) -> None:
        """The key of an order that is rolled out, failed or given up, and any copy a stop in
        the middle of writing it left behind. Gone already is fine."""
        name = f"order-{order}"
        self._delete(self._path(name, ".pem").name, name)

    # --- the account's address at the CA (no secret) ------------------------------------

    def save_account_url(self, directory: str, key: jws.AccountKey, url: str) -> None:
        name = account_name(directory)
        data = {"directory": directory, "key": jws.thumbprint(key), "url": url}
        self._write(self._path(name, ".json"), json.dumps(data).encode("utf-8"), name, replace=True)

    def account_url(self, directory: str, key: jws.AccountKey) -> str | None:
        """None if it was never saved, belongs to another key or cannot be used: the CA can
        be asked again. Checked like an address from the CA, as a request goes there."""
        name = account_name(directory)
        try:
            data = json.loads(self._read(self._path(name, ".json"), name))
        except (KeyStoreError, ValueError, RecursionError):
            return None
        if not isinstance(data, dict) or (data.get("directory"), data.get("key")) != (directory, jws.thumbprint(key)):
            return None
        try:
            return checked_url(data.get("url"))
        except AcmeError:
            return None


def key_pem(key: rsa.RSAPrivateKey) -> Secret:
    """The unencrypted key on its way to NPM and the SSH targets."""
    return Secret(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode("ascii"))


def csr_der(key: rsa.RSAPrivateKey, names: tuple[str, ...]) -> bytes:
    """The certificate request: every name as SAN, the first one that fits (64 characters)
    also as common name, which some commercial CAs still ask for."""
    if not names or len(set(names)) != len(names) \
            or not all(DOMAIN_RE.fullmatch(n.removeprefix("*.")) for n in names):
        raise ValueError("names must be lower-case DNS names, each once")
    cn = next((n for n in names if len(n) <= 64), None)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    return (x509.CertificateSigningRequestBuilder().subject_name(subject)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
