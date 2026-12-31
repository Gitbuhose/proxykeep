# SPDX-License-Identifier: GPL-3.0-or-later
"""The signatures of ACME (RFC 8555, RFC 7515): only what one account needs – ES256 with
a P-256 account key (what ProxyKeep makes itself), RS256 with an RSA one (what another client
made, `read_key`), and HS256 for the external account binding. The mathematics are
`cryptography`'s; here is only the form around them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

AccountKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
MIN_MAC_KEY = 16        # bytes; the CAs hand out 32 and more
RSA_BITS = range(2048, 4097)
MAX_KEY_TEXT = 16 * 1024

# KeyTextError codes
NO_KEY, ENCRYPTED, KIND = "no_key", "encrypted", "kind"


class KeyTextError(ValueError):
    """`code`: no_key (no private key in a form read here), encrypted, kind. Never holds
    anything of the text."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mac_key(text: str) -> bytes | None:
    """The EAB key as the CA shows it: base64url, with or without padding (`+` and `/` of
    plain base64 are taken too). None if it is none."""
    text = text.strip().rstrip("=").replace("+", "-").replace("/", "_")
    try:
        raw = text.encode("ascii")
        key = base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None
    return key if len(key) >= MIN_MAC_KEY else None


def _json(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def usable(key: object) -> bool:
    """An account key ProxyKeep can sign with."""
    if isinstance(key, rsa.RSAPrivateKey):
        return key.key_size in RSA_BITS
    return isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == "secp256r1"


def _number(data: dict, name: str) -> int:
    value = data[name]
    raw = value.encode("ascii") if isinstance(value, str) else b""
    if not raw:
        raise ValueError(name)
    return int.from_bytes(base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True), "big")


def _from_jwk(data: dict) -> AccountKey:
    """RFC 7518 6.2 and 6.3. `cryptography` checks that the numbers belong together."""
    if data.get("kty") == "RSA":
        n, e, d, p, q = (_number(data, name) for name in ("n", "e", "d", "p", "q"))
        if n.bit_length() not in RSA_BITS:             # before the arithmetic with it
            raise KeyTextError(KIND)
        return rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
                                     rsa.RSAPublicNumbers(e, n)).private_key()
    if data.get("kty") == "EC" and data.get("crv") == "P-256":
        x, y, d = (_number(data, name) for name in ("x", "y", "d"))
        return ec.EllipticCurvePrivateNumbers(d, ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())).private_key()
    raise KeyTextError(KIND)


def read_key(text: bytes) -> AccountKey:
    """An account key as other ACME clients keep it: a JWK (certbot's `private_key.json`) or
    PEM without a password. Raises KeyTextError."""
    text = text.strip()
    if len(text) > MAX_KEY_TEXT:
        raise KeyTextError(NO_KEY)
    try:
        if text.startswith(b"{"):
            key = _from_jwk(json.loads(text))
        else:
            key = serialization.load_pem_private_key(text, password=None)
    except KeyTextError:
        raise
    except TypeError:                                  # PEM with a password; a JWK raises none
        raise KeyTextError(ENCRYPTED) from None
    except Exception:  # noqa: BLE001 - whatever is wrong with it, the text must not get into a traceback
        raise KeyTextError(NO_KEY) from None
    if not usable(key):
        raise KeyTextError(KIND)
    return key


def jwk(key: AccountKey) -> dict:
    n = key.public_key().public_numbers()
    if isinstance(n, rsa.RSAPublicNumbers):
        return {"e": _uint(n.e), "kty": "RSA", "n": _uint(n.n)}
    return {"crv": "P-256", "kty": "EC", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}


def _uint(value: int) -> str:
    """RFC 7518 2: as many bytes as it takes, no zero in front."""
    return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def thumbprint(key: AccountKey) -> str:
    """RFC 7638: SHA-256 over the required members in lexical order, without blanks."""
    return b64(hashlib.sha256(_json(jwk(key))).digest())


def _body(protected: dict, payload: bytes, signer) -> dict:
    head, text = b64(_json(protected)), b64(payload)
    return {"protected": head, "payload": text, "signature": b64(signer(f"{head}.{text}".encode("ascii")))}


def sign(key: AccountKey, *, url: str, nonce: str, payload: dict | None,
         account: str | None) -> dict:
    """A request. `payload` None is a POST-as-GET (an empty payload, RFC 8555 6.3); without
    `account` (its URL) the public key goes along instead (only for newAccount)."""
    is_rsa = isinstance(key, rsa.RSAPrivateKey)
    protected = {"alg": "RS256" if is_rsa else "ES256", "nonce": nonce, "url": url}
    if account is None:
        protected["jwk"] = jwk(key)
    else:
        protected["kid"] = account

    def signer(data: bytes) -> bytes:
        if is_rsa:
            return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")      # RFC 7518 3.4, not DER

    return _body(protected, b"" if payload is None else _json(payload), signer)


def binding(key: AccountKey, *, url: str, kid: str, mac: bytes) -> dict:
    """The external account binding (RFC 8555 7.3.4): the account's public key, signed with
    the key the CA handed out for the customer account. It carries no nonce."""
    return _body({"alg": "HS256", "kid": kid, "url": url}, _json(jwk(key)),
                 lambda data: hmac.new(mac, data, hashlib.sha256).digest())
