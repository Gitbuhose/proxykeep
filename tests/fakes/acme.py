# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for an ACME CA with external account binding, shaped after Pebble v2.9.0
(tests_live/test_acme_live.py) and what was measured by hand at a commercial CA
(docs/design.md, "Known traps"): finalising takes as long as `processing_polls` says, and while
one order is processing the finalisation of another one fails with serverInternal.

Every request is checked like a real CA does: the signature, the `url`, a nonce that was
handed out and never used, the account. `calls` lists what was asked, `hook` lets a test
answer in place of the CA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import UTC, datetime, timedelta

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import certgen

BASE = "https://ca.example.org"
DIRECTORY = f"{BASE}/directory"
KID, MAC = "kid-1", b"a test key of thirty-two bytes.."
ERROR = "urn:ietf:params:acme:error:"


def unb64(text: str) -> bytes:
    assert "=" not in text
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Refused(Exception):
    def __init__(self, status: int, kind: str, detail: str = "", **headers):
        self.status, self.kind, self.detail, self.headers = status, kind, detail, headers


class FakeAcme:
    def __init__(self, *, binding=True, processing_polls=2):
        self.binding = binding
        self.processing_polls = processing_polls
        self.days = 90                           # validity of what it issues
        self.binding_first = False               # asks for the binding before it looks for the key
        self.terms = "https://ca.example.org/terms"
        self.nonces: set[str] = set()
        self.bad_nonces = 0                      # refuse this many good nonces
        self.accounts: dict[str, dict] = {}      # thumbprint -> account
        self.orders: list[dict] = []
        self.txt: set[str] = set()               # values a look-up at _acme-challenge would find
        self.calls: list[str] = []
        self.payloads: list[object] = []
        self.hook = None                         # callable(method, path) -> httpx.Response or None
        self.extra_problem: dict = {}
        self.accept = ""

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def nonce(self) -> str:
        value = secrets.token_urlsafe(16)
        self.nonces.add(value)
        return value

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(f"{request.method} {path}")
        if self.hook is not None:
            answer = self.hook(request.method, path)
            if answer is not None:
                return answer
        try:
            return self.route(request, path)
        except Refused as r:
            body = {"type": ERROR + r.kind, "detail": r.detail, "status": r.status, **self.extra_problem}
            return httpx.Response(r.status, json=body, headers={
                "Content-Type": "application/problem+json", "Replay-Nonce": self.nonce(),
                **{k.replace("_", "-"): v for k, v in r.headers.items()}})

    def answer(self, status: int, data, **headers) -> httpx.Response:
        return httpx.Response(status, json=data, headers={
            "Replay-Nonce": self.nonce(), **{k.replace("_", "-"): v for k, v in headers.items()}})

    def route(self, request: httpx.Request, path: str) -> httpx.Response:
        if request.method == "GET":
            assert path == "/directory"
            meta = {"termsOfService": self.terms}
            if self.binding:
                meta["externalAccountRequired"] = True
            return httpx.Response(200, json={"newNonce": f"{BASE}/nonce", "newAccount": f"{BASE}/new-account",
                                             "newOrder": f"{BASE}/new-order", "meta": meta})
        if request.method == "HEAD":
            assert path == "/nonce"
            return httpx.Response(200, headers={"Replay-Nonce": self.nonce()})
        assert request.method == "POST" and request.headers["content-type"] == "application/jose+json"
        self.accept = request.headers["accept"]
        head, payload, thumb = self.verify(request)
        if path == "/new-account":
            return self.new_account(head, payload, thumb)
        account = next((a for a in self.accounts.values() if a["url"] == head["kid"]), None)
        assert account is not None and account["thumb"] == thumb
        self.payloads.append(payload)
        parts = path.strip("/").split("/")
        if parts[0] == "account":
            if payload is not None:
                raise Refused(400, "malformed", "Use POST-as-GET")
            return self.answer(200, {"status": account["status"]})
        if path == "/new-order":
            return self.new_order(payload)
        order = self.orders[int(parts[1])]
        return getattr(self, parts[0])(order, payload, *parts[2:])

    def verify(self, request: httpx.Request):
        body = json.loads(request.content)
        assert set(body) == {"protected", "payload", "signature"}
        head = json.loads(unb64(body["protected"]))
        assert head["url"] == str(request.url)
        assert ("jwk" in head) != ("kid" in head)
        jwk = head.get("jwk") or next(a["jwk"] for a in self.accounts.values() if a["url"] == head["kid"])
        raw, signed = unb64(body["signature"]), f"{body['protected']}.{body['payload']}".encode()
        if jwk["kty"] == "RSA":
            assert head["alg"] == "RS256" and set(jwk) == {"e", "kty", "n"}
            rsa.RSAPublicNumbers(int.from_bytes(unb64(jwk["e"]), "big"), int.from_bytes(unb64(jwk["n"]), "big")) \
                .public_key().verify(raw, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            assert head["alg"] == "ES256" and len(raw) == 64
            ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(jwk["x"]), "big"),
                                          int.from_bytes(unb64(jwk["y"]), "big"), ec.SECP256R1()).public_key().verify(
                encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
                signed, ec.ECDSA(hashes.SHA256()))
        if head["nonce"] not in self.nonces or self.bad_nonces:
            self.bad_nonces = max(0, self.bad_nonces - 1)
            raise Refused(400, "badNonce", "JWS has an invalid anti-replay nonce")
        self.nonces.discard(head["nonce"])
        thumb = b64(hashlib.sha256(json.dumps({k: jwk[k] for k in sorted(jwk)},
                                              separators=(",", ":")).encode()).digest())
        return head, json.loads(unb64(body["payload"])) if body["payload"] else None, thumb

    def new_account(self, head, payload, thumb) -> httpx.Response:
        known = self.accounts.get(thumb)
        if known is not None:
            return self.answer(200, {"status": known["status"]}, Location=known["url"])
        if self.binding_first and "externalAccountBinding" not in payload:
            raise Refused(403, "externalAccountRequired", "a binding is needed")
        if payload.get("onlyReturnExisting"):
            raise Refused(400, "accountDoesNotExist", "no account for this key")
        assert payload["termsOfServiceAgreed"] is True
        if self.binding:
            eab = payload.get("externalAccountBinding")
            if eab is None:
                raise Refused(403, "externalAccountRequired", "a binding is needed")
            inner = json.loads(unb64(eab["protected"]))
            good = hmac.new(MAC, f"{eab['protected']}.{eab['payload']}".encode(), hashlib.sha256).digest()
            if inner != {"alg": "HS256", "kid": KID, "url": head["url"]} \
                    or not hmac.compare_digest(good, unb64(eab["signature"])) \
                    or json.loads(unb64(eab["payload"])) != head["jwk"]:
                raise Refused(403, "unauthorized", "external account binding JWS verification error")
        account = {"url": f"{BASE}/account/{len(self.accounts)}", "status": "valid", "jwk": head["jwk"],
                   "thumb": thumb, "contact": payload.get("contact")}
        self.accounts[thumb] = account
        return self.answer(201, {"status": "valid"}, Location=account["url"])

    # --- orders ---------------------------------------------------------------------------

    def new_order(self, payload) -> httpx.Response:
        names = [i["value"] for i in payload["identifiers"]]
        order = {"n": len(self.orders), "names": names, "status": "pending", "polls": 0, "pem": None,
                 "auths": [{"name": n.removeprefix("*."), "wildcard": n.startswith("*."), "status": "pending",
                            "token": secrets.token_urlsafe(24)} for n in names]}
        self.orders.append(order)
        return self.answer(201, self.show(order), Location=f"{BASE}/order/{order['n']}")

    def show(self, order) -> dict:
        n = order["n"]
        out = {"status": order["status"], "finalize": f"{BASE}/finalize/{n}",
               "identifiers": [{"type": "dns", "value": v} for v in order["names"]],
               "authorizations": [f"{BASE}/authz/{n}/{i}" for i in range(len(order["auths"]))]}
        if order["status"] == "valid":
            out["certificate"] = f"{BASE}/cert/{n}"
        if order.get("error"):
            out["error"] = order["error"]
        return out

    def order(self, order, payload) -> httpx.Response:
        assert payload is None
        if order["status"] == "processing":
            order["polls"] += 1
            if order["polls"] > self.processing_polls:
                order["status"] = "valid"
        return self.answer(200, self.show(order), Retry_After="7")

    def authz(self, order, payload, index) -> httpx.Response:
        assert payload is None
        return self.answer(200, self.show_auth(order, int(index)))

    def show_auth(self, order, i) -> dict:
        a = order["auths"][i]
        challenge = {"type": "dns-01", "url": f"{BASE}/challenge/{order['n']}/{i}", "token": a["token"],
                     "status": a["status"]}
        if a["status"] == "invalid":
            challenge["error"] = {"type": ERROR + "unauthorized", "detail": "Correct value not found"}
        out = {"status": a["status"], "identifier": {"type": "dns", "value": a["name"]},
               "challenges": [{"type": "http-01", "url": f"{BASE}/no", "token": a["token"], "status": "pending"},
                              challenge]}
        if a["wildcard"]:
            out["wildcard"] = True
        return out

    def challenge(self, order, payload, index) -> httpx.Response:
        assert payload == {}
        a = order["auths"][int(index)]
        thumb = next(iter(self.accounts))
        want = b64(hashlib.sha256(f"{a['token']}.{thumb}".encode()).digest())
        a["status"] = "valid" if want in self.txt else "invalid"
        states = {x["status"] for x in order["auths"]}
        order["status"] = "invalid" if "invalid" in states else "ready" if states == {"valid"} else "pending"
        return self.answer(200, {"status": "processing"})

    def finalize(self, order, payload) -> httpx.Response:
        if order["status"] != "ready":
            raise Refused(403, "orderNotReady", f"the order is {order['status']}")
        if any(o["status"] == "processing" for o in self.orders):
            raise Refused(400, "serverInternal", "Failed to obtain certificate")
        csr = x509.load_der_x509_csr(unb64(payload["csr"]))
        assert csr.is_signature_valid
        names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert sorted(names.get_values_for_type(x509.DNSName)) == sorted(order["names"])
        order["pem"] = self.issue(csr)
        order["status"] = "processing"
        return self.answer(200, self.show(order))

    def issue(self, csr) -> str:
        _root, inter, key = certgen.ca()
        names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        now = datetime.now(UTC)
        leaf = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(inter.subject)
                .public_key(csr.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=self.days))
                .add_extension(names, critical=False)
                .sign(key, hashes.SHA256()))
        return leaf.public_bytes(serialization.Encoding.PEM).decode() + "\n" + certgen.chain_pem()

    def cert(self, order, payload) -> httpx.Response:
        assert payload is None and self.accept == "application/pem-certificate-chain"
        return httpx.Response(200, text=order["pem"], headers={
            "Content-Type": "application/pem-certificate-chain", "Replay-Nonce": self.nonce()})
