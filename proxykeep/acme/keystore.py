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
import stat
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from proxykeep.acme import jws
from proxykeep.acme.client import AcmeError, checked_url
from proxykeep.config import DOMAIN_RE
from proxykeep.secret import Secret

log = logging.getLogger("proxykeep.acme")

NAME_RE = re.compile(r"(account|order)-[a-z0-9]{1,40}")
STORE_RE = re.compile(r"[0-9a-f]{32}")
MAX_FILE = 16 * 1024
ORDER_KEY_BITS = 2048        # RSA: what every SSH receiver and the measured CA take

# KeyStoreError codes
MISSING, UNREADABLE, LOCKED, EXISTS, UNWRITABLE = "missing", "unreadable", "locked", "exists", "unwritable"


class KeyStoreError(RuntimeError):
    """`code`: missing, unreadable (no such permission, no PEM), locked (another
    ACME_KEY_SECRET), exists, unwritable. Never holds anything of a file."""

    def __init__(self, code: str, name: str):
        self.code, self.name = code, name
        super().__init__(f"{name}: {code}")


def account_name(directory: str) -> str:
    """One account per CA: another ACME_DIRECTORY gets a key of its own."""
    return "account-" + hashlib.sha256(directory.encode("utf-8")).hexdigest()[:24]


class KeyStore:
    def __init__(self, data_dir: str, secret: str):
        self._dir = Path(data_dir) / "acme"
        self._secret = secret.encode("utf-8")

    def __repr__(self) -> str:
        return f"KeyStore({str(self._dir)!r})"

    def _password(self, name: str) -> bytes:
        return hmac.new(self._secret, f"proxykeep acme key v1:{name}".encode(), hashlib.sha256).hexdigest().encode()

    def _path(self, name: str, suffix: str) -> Path:
        if not NAME_RE.fullmatch(name):
            raise ValueError("bad key name")
        return self._dir / f"{name}{suffix}"

    # --- files --------------------------------------------------------------------------

    def _write(self, path: Path, data: bytes, name: str, *, replace: bool = False) -> None:
        """Whole or not at all: written beside its place, synced, then moved there. Without
        `replace` never over an existing file (link() fails if the name is taken, rename()
        would not)."""
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
        try:
            self._make_dir()
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                if replace:
                    os.replace(tmp, path)
                else:
                    os.link(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
            self._sync(self._dir)
        except FileExistsError:
            raise KeyStoreError(EXISTS, name) from None
        except OSError as exc:
            log.error("cannot write %s (%s)", path, exc.strerror)
            raise KeyStoreError(UNWRITABLE, name) from None

    def _make_dir(self) -> None:
        """The folder itself, not a link to one, and for nobody else (mode 700 also when it
        was there before)."""
        try:
            self._dir.mkdir(mode=0o700)
            self._sync(self._dir.parent)       # or a power cut takes the folder with the key
        except FileExistsError:
            pass
        fd = os.open(self._dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
                os.fchmod(fd, 0o700)
        finally:
            os.close(fd)

    @staticmethod
    def _sync(folder: Path) -> None:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _read(self, path: Path, name: str) -> bytes:
        """A plain file in the folder itself: links are refused, a pipe would block without
        O_NONBLOCK."""
        fds: list[int] = []
        data = b""
        try:
            fds.append(os.open(self._dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
            fds.append(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fds[0]))
            if not stat.S_ISREG(os.fstat(fds[1]).st_mode):
                raise KeyStoreError(UNREADABLE, name)
            while len(data) <= MAX_FILE and (part := os.read(fds[1], MAX_FILE + 1)):
                data += part
        except FileNotFoundError:
            raise KeyStoreError(MISSING, name) from None
        except OSError as exc:
            log.error("cannot read %s (%s)", path, exc.strerror)
            raise KeyStoreError(UNREADABLE, name) from None
        finally:
            for fd in fds:
                os.close(fd)
        if len(data) > MAX_FILE:
            raise KeyStoreError(UNREADABLE, name)
        return data

    def store_id(self) -> str:
        """A random name of this folder, made on first use. Two containers may share the
        database but not /data: an order goes on only where its key is."""
        path = self._dir / "store"
        for _ in range(2):
            try:
                text = self._read(path, "store").decode("ascii", "replace").strip()
            except KeyStoreError as exc:
                if exc.code != MISSING:
                    raise
            else:
                if not STORE_RE.fullmatch(text):
                    raise KeyStoreError(UNREADABLE, "store")
                return text
            try:
                self._write(path, (secrets.token_hex(16) + "\n").encode(), "store")
            except KeyStoreError as exc:
                if exc.code != EXISTS:                 # somebody else was quicker: read theirs
                    raise
        raise KeyStoreError(MISSING, "store")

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
        file = self._path(name, ".pem").name
        try:
            fd = os.open(self._dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        except OSError as exc:
            log.error("cannot delete the key %s (%s)", name, exc.strerror)
            raise KeyStoreError(UNWRITABLE, name) from None
        try:
            for left in os.listdir(fd):
                if left == file or left.startswith(f".{file}."):
                    os.unlink(left, dir_fd=fd)
            os.fsync(fd)
        except OSError as exc:
            log.error("cannot delete the key %s (%s)", name, exc.strerror)
            raise KeyStoreError(UNWRITABLE, name) from None
        finally:
            os.close(fd)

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
