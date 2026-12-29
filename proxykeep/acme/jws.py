# SPDX-License-Identifier: GPL-3.0-or-later
"""The signatures of ACME (RFC 8555, RFC 7515): only what one account needs – ES256 with
a P-256 account key, and HS256 for the external account binding. The mathematics are
`cryptography`'s; here is only the form around them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

MIN_MAC_KEY = 16        # bytes; the CAs hand out 32 and more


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


def jwk(key: ec.EllipticCurvePrivateKey) -> dict:
    n = key.public_key().public_numbers()
    return {"crv": "P-256", "kty": "EC", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}


def thumbprint(key: ec.EllipticCurvePrivateKey) -> str:
    """RFC 7638: SHA-256 over the required members in lexical order, without blanks."""
    return b64(hashlib.sha256(_json(jwk(key))).digest())


def _body(protected: dict, payload: bytes, signer) -> dict:
    head, text = b64(_json(protected)), b64(payload)
    return {"protected": head, "payload": text, "signature": b64(signer(f"{head}.{text}".encode("ascii")))}


def sign(key: ec.EllipticCurvePrivateKey, *, url: str, nonce: str, payload: dict | None,
         account: str | None) -> dict:
    """A request. `payload` None is a POST-as-GET (an empty payload, RFC 8555 6.3); without
    `account` (its URL) the public key goes along instead (only for newAccount)."""
    protected = {"alg": "ES256", "nonce": nonce, "url": url}
    if account is None:
        protected["jwk"] = jwk(key)
    else:
        protected["kid"] = account

    def signer(data: bytes) -> bytes:
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")      # RFC 7518 3.4, not DER

    return _body(protected, b"" if payload is None else _json(payload), signer)


def binding(key: ec.EllipticCurvePrivateKey, *, url: str, kid: str, mac: bytes) -> dict:
    """The external account binding (RFC 8555 7.3.4): the account's public key, signed with
    the key the CA handed out for the customer account. It carries no nonce."""
    return _body({"alg": "HS256", "kid": kid, "url": url}, _json(jwk(key)),
                 lambda data: hmac.new(mac, data, hashlib.sha256).digest())
