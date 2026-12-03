# SPDX-License-Identifier: GPL-3.0-or-later
"""Sign-in: scrypt password hashes, signed session cookies, per-form CSRF tokens and a
brake on repeated failures.

Password hash format (also accepted from ADMIN_PASSWORD_HASH):

    scrypt$<n>$<r>$<p>$<salt, base64url>$<hash, base64url>

The session cookie carries user name, password generation, issue time and the time it
was last seen, signed with HMAC-SHA256 under a key derived from APP_SECRET. It ends after
SESSION_IDLE_HOURS without a request and at the latest SESSION_MAX_DAYS after sign-in;
a new password (new generation) ends every session of that account.

Failed sign-ins are logged in one fixed line for log watchers such as CrowdSec:

    proxykeep: login failed from=<ip> user="<name>"
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass

from sqlalchemy import Connection, Engine, insert, select, update

from proxykeep.db.engine import utcnow
from proxykeep.db.tables import account

log = logging.getLogger("proxykeep.auth")

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
SCRYPT_MAX_N = 2 ** 20            # refuse hashes that would make every sign-in slow
MAXMEM = 128 * 1024 * 1024
MIN_PASSWORD = 12
MAX_PASSWORD = 1024


class AuthError(ValueError):
    pass


# --- passwords ----------------------------------------------------------------------------

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _same(a: str, b: str) -> bool:
    """Constant-time comparison that also accepts non-ASCII input."""
    return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode("utf-8", "replace"))


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def check_password_rules(password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"the password needs at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        raise AuthError("the password is too long")


def hash_password(password: str) -> str:
    check_password_rules(password)
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                            maxmem=MAXMEM, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def parse_hash(stored: str) -> tuple[int, int, int, bytes, bytes]:
    try:
        kind, n, r, p, salt, digest = stored.split("$")
        n_i, r_i, p_i = int(n), int(r), int(p)
        salt_b, digest_b = _unb64(salt), _unb64(digest)
    except (ValueError, TypeError):
        raise AuthError("not a ProxyKeep password hash") from None
    if kind != "scrypt" or n_i < 2 ** 14 or n_i > SCRYPT_MAX_N or n_i & (n_i - 1) or not 1 <= r_i <= 32 \
            or not 1 <= p_i <= 4 or len(salt_b) < 16 or len(digest_b) < 32:
        raise AuthError("not a ProxyKeep password hash")
    return n_i, r_i, p_i, salt_b, digest_b


def verify_password(password: str, stored: str) -> bool:
    if len(password) > MAX_PASSWORD:
        return False
    try:
        n, r, p, salt, digest = parse_hash(stored)
    except AuthError:
        return False
    got = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=MAXMEM, dklen=len(digest))
    return hmac.compare_digest(got, digest)


_DUMMY_HASH = None


def dummy_verify(password: str) -> None:
    """Spend the same time as a real check, so unknown names cannot be told apart."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("x" * MIN_PASSWORD)
    verify_password(password, _DUMMY_HASH)


# --- accounts -----------------------------------------------------------------------------

@dataclass(frozen=True)
class Account:
    id: int
    name: str
    password_hash: str
    generation: int


def get_account(conn: Connection, name: str) -> Account | None:
    row = conn.execute(select(account).where(account.c.name == name)).first()
    if row is None:
        return None
    return Account(row.id, row.name, row.password_hash, row.generation)


def has_account(conn: Connection) -> bool:
    return conn.execute(select(account.c.id).limit(1)).first() is not None


def create_account(conn: Connection, name: str, password_hash: str) -> None:
    parse_hash(password_hash)
    now = utcnow()
    conn.execute(insert(account).values(name=name, password_hash=password_hash, generation=1,
                                        created_at=now, updated_at=now))


def set_password_hash(conn: Connection, name: str, password_hash: str) -> bool:
    """Replace the hash and bump the generation (ends all sessions). False if no such account."""
    parse_hash(password_hash)
    res = conn.execute(update(account).where(account.c.name == name).values(
        password_hash=password_hash, generation=account.c.generation + 1, updated_at=utcnow()))
    return res.rowcount == 1


def sync_env_admin(engine: Engine, name: str, password_hash: str | None) -> str:
    """Make the account from ADMIN_USER/ADMIN_PASSWORD_HASH exist with that hash.
    Returns 'created', 'updated' or 'unchanged' ('' without a hash)."""
    if not password_hash:
        return ""
    parse_hash(password_hash)
    with engine.begin() as conn:
        acc = get_account(conn, name)
        if acc is None:
            create_account(conn, name, password_hash)
            return "created"
        if not _same(acc.password_hash, password_hash):
            set_password_hash(conn, name, password_hash)
            return "updated"
    return "unchanged"


# --- application secret -------------------------------------------------------------------

def load_app_secret(configured: str | None, data_dir: str) -> bytes:
    """APP_SECRET if set, otherwise a random secret kept in <data_dir>/app_secret (mode 600)."""
    if configured:
        return configured.encode("utf-8")
    path = os.path.join(data_dir, "app_secret")
    try:
        with open(path, "rb") as fh:
            data = fh.read().strip()
        if len(data) >= 32:
            return data
    except FileNotFoundError:
        pass
    data = secrets.token_urlsafe(48).encode("ascii")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    log.info("generated a new application secret in %s", path)
    return data


def derive_key(secret: bytes, purpose: str) -> bytes:
    return hmac.new(secret, f"proxykeep {purpose} v1".encode(), hashlib.sha256).digest()


# --- sessions -----------------------------------------------------------------------------

@dataclass(frozen=True)
class Session:
    user: str
    generation: int
    issued: int
    seen: int


class SessionSigner:
    def __init__(self, key: bytes, idle_seconds: int, max_seconds: int):
        self.key = key
        self.idle = idle_seconds
        self.max = max_seconds

    def _sig(self, payload: str) -> str:
        return _b64(hmac.new(self.key, payload.encode("ascii"), hashlib.sha256).digest())

    def dump(self, s: Session) -> str:
        raw = json.dumps({"u": s.user, "g": s.generation, "i": s.issued, "s": s.seen}, separators=(",", ":"))
        payload = _b64(raw.encode("utf-8"))
        return f"{payload}.{self._sig(payload)}"

    def load(self, cookie: str | None, now: int | None = None) -> Session | None:
        if not cookie or len(cookie) > 4096 or not cookie.isascii() or cookie.count(".") != 1:
            return None
        payload, sig = cookie.split(".")
        if not _same(sig, self._sig(payload)):
            return None
        try:
            data = json.loads(_unb64(payload))
            s = Session(str(data["u"]), int(data["g"]), int(data["i"]), int(data["s"]))
        except (ValueError, KeyError, TypeError):
            return None
        now = int(time.time()) if now is None else now
        if now - s.seen > self.idle or now - s.issued > self.max or s.issued > now + 60:
            return None
        return s


# --- CSRF ---------------------------------------------------------------------------------

class CsrfTokens:
    """A token per form: HMAC over the session (or the pre-login nonce) and the form's
    path. A token taken from one form is useless for another."""

    def __init__(self, key: bytes):
        self.key = key

    def make(self, binding: str, form: str) -> str:
        return _b64(hmac.new(self.key, f"{binding}|{form}".encode(), hashlib.sha256).digest())

    def check(self, binding: str, form: str, token: str | None) -> bool:
        if not token or not binding:
            return False
        return _same(token, self.make(binding, form))


def session_binding(s: Session) -> str:
    return f"s:{s.user}:{s.generation}:{s.issued}"


# --- brake on failures --------------------------------------------------------------------

class Throttle:
    """After 3 failures for an address (or a user name), each further attempt has to wait:
    5 s, 10 s, 20 s ... up to 5 minutes. Entries are forgotten after an hour of quiet."""

    FREE = 3
    FORGET = 3600
    LIMIT = 10_000

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._fail: dict[str, tuple[int, float]] = {}

    def _delay(self, count: int) -> float:
        if count < self.FREE:
            return 0.0
        return float(min(5 * 2 ** (count - self.FREE), 300))

    def wait(self, *keys: str) -> float:
        now = self._clock()
        with self._lock:
            worst = 0.0
            for k in keys:
                entry = self._fail.get(k)
                if entry is None:
                    continue
                count, last = entry
                if now - last > self.FORGET:
                    del self._fail[k]
                    continue
                worst = max(worst, last + self._delay(count) - now)
            return max(worst, 0.0)

    def failed(self, *keys: str) -> None:
        now = self._clock()
        with self._lock:
            if len(self._fail) >= self.LIMIT:
                for k in sorted(self._fail, key=lambda x: self._fail[x][1])[: self.LIMIT // 10]:
                    del self._fail[k]
            for k in keys:
                count, _ = self._fail.get(k, (0, now))
                self._fail[k] = (count + 1, now)

    def succeeded(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fail.pop(k, None)


def log_failure(ip: str, user: str) -> None:
    safe = "".join(c if c.isprintable() and c not in '"\\' else "?" for c in user[:64])
    log.warning('proxykeep: login failed from=%s user="%s"', ip, safe)


def check_setup_code(given: str, expected: str | None) -> bool:
    return bool(expected) and _same(given.strip().lower(), expected)


def new_setup_code() -> str:
    raw = secrets.token_hex(6)
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"
