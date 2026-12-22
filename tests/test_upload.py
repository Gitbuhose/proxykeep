# SPDX-License-Identifier: GPL-3.0-or-later
"""The checks before an upload (upload.check): key, certificate, chain, hints, and what
goes to NPM."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from proxykeep import inventory, upload
from proxykeep.secret import Secret

import scenario
from certgen import CLIENT, SERVER, USES, ca, chain_pem, key_pem, key_usage, leaf, pem, root_pem, used_chain, used_leaf
from switchhelp import trust

NOW = datetime.now(UTC)


def keyed_leaf(key, names=("*.example.org", "example.org"), *, issuer=None, issuer_key=None, days=200,
               ca_flag=False, start=-1, usage=None):
    _root, inter, int_key = ca()
    issuer, issuer_key = issuer or inter, issuer_key or int_key
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
         .issuer_name(issuer.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW + timedelta(days=start)).not_valid_after(NOW + timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False))
    if ca_flag:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    if usage is not None:
        b = b.add_extension(usage, critical=True)
    return b.sign(issuer_key, hashes.SHA256())


def key_text(key, fmt=serialization.PrivateFormat.PKCS8, password=None) -> str:
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, fmt, enc).decode()


def check(cert, chain="", key="", name="", inv=None, tr=None):
    return upload.check(name, cert, chain, Secret(key), tr or trust(), inv)


def keys(c):
    return [p.key for p in c.problems]


def test_ok_rsa_pkcs8():
    c = check(pem(leaf(days_left=150)), chain_pem(), key_pem("rsa"))
    assert c.ok, c.problems
    assert c.chain_pem == chain_pem() and c.certificate_pem.startswith("-----BEGIN CERTIFICATE-----")
    assert c.key.reveal().startswith("-----BEGIN PRIVATE KEY-----")
    assert c.hints == [] and c.path == ("*.example.org", "Test DV CA R1", "Test Root CA")


def test_ok_ec_sec1_with_crlf():
    k = key_pem("ec", "traditional")
    assert "BEGIN EC PRIVATE KEY" in k
    crlf = lambda t: t.replace("\n", "\r\n")  # noqa: E731
    c = check(crlf(pem(leaf(days_left=150, key="ec"))), crlf(chain_pem()), crlf(k))
    assert c.ok, c.problems
    assert "\r" not in c.key.reveal() and "\r" not in c.certificate_pem


def test_ok_rsa_pkcs1():
    k = key_pem("rsa", "traditional")
    assert "BEGIN RSA PRIVATE KEY" in k
    assert check(pem(leaf(days_left=150)), chain_pem(), k).ok


def test_fullchain_in_one_field_with_root():
    full = pem(leaf(days_left=150)) + chain_pem() + root_pem()
    c = check(full, "", key_pem())
    assert c.ok, c.problems
    assert c.chain_pem == chain_pem()                      # root left out
    assert [h.key for h in c.hints] == ["root_dropped"]


def _ca(name, key, issuer=None, issuer_key=None):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=900))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(issuer_key or key, hashes.SHA256()))


def test_reordered_chain():
    """root → A → B → leaf, with the chain given as A, B (wrong way round)."""
    from proxykeep.certcheck import TrustStore
    rk, ak, bk, lk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(4))
    root = _ca("Own Root", rk)
    a = _ca("Own A", ak, root, rk)
    b = _ca("Own B", bk, a, ak)
    lf = keyed_leaf(lk, issuer=b, issuer_key=bk)
    c = check(pem(lf), pem(a) + pem(b), key_text(lk), tr=TrustStore((root,), 0, 1))
    assert c.ok, c.problems
    assert c.chain_pem == pem(b) + pem(a)                   # sent in path order
    assert [h.key for h in c.hints] == ["reordered"]
    c = check(pem(lf) + pem(root) + pem(a) + pem(b), "", key_text(lk), tr=TrustStore((root,), 0, 1))
    assert c.ok and c.chain_pem == pem(b) + pem(a)
    assert sorted(h.key for h in c.hints) == ["reordered", "root_dropped"]


@pytest.mark.parametrize("fmt", [serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL])
def test_encrypted_key(fmt):
    k = rsa.generate_private_key(65537, 2048)
    c = check(pem(keyed_leaf(k)), chain_pem(), key_text(k, fmt, b"secret-pw"))
    assert keys(c) == ["key_encrypted"]


def test_key_problems():
    cert = pem(leaf(days_left=150))
    assert keys(check(cert, chain_pem(), "")) == ["key_missing"]
    assert keys(check(cert, chain_pem(), key_pem() + key_pem())) == ["key_many"]
    broken = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n"
    assert keys(check(cert, chain_pem(), broken)) == ["key_unreadable"]
    assert keys(check(cert, chain_pem(), key_pem("ec"))) == ["key_mismatch"]
    assert keys(check(cert, chain_pem(), key_pem() + "\n" + cert)) == []      # a certificate next to the key is fine


def test_weak_and_unsupported_keys():
    small = rsa.generate_private_key(65537, 1024)
    c = check(pem(keyed_leaf(small)), chain_pem(), key_text(small))
    assert keys(c) == ["key_weak"] and c.problems[0].params == {"bits": 1024}
    for k, label in ((ed25519.Ed25519PrivateKey.generate(), "Ed25519"),
                     (ec.generate_private_key(ec.SECP521R1()), "EC secp521r1")):
        c = check(pem(keyed_leaf(k)), chain_pem(), key_text(k))
        assert keys(c) == ["key_type"] and c.problems[0].params == {"type": label}


def test_validity():
    k = rsa.generate_private_key(65537, 2048)
    assert keys(check(pem(keyed_leaf(k, days=-1, start=-30)), chain_pem(), key_text(k))) == ["expired"]
    assert keys(check(pem(keyed_leaf(k, start=2)), chain_pem(), key_text(k))) == ["not_yet_valid"]


def test_certificate_problems():
    k = rsa.generate_private_key(65537, 2048)
    assert "cert_is_ca" in keys(check(pem(keyed_leaf(k, ca_flag=True)), chain_pem(), key_text(k)))
    assert keys(check("", chain_pem(), key_pem())) == ["cert_missing"]
    assert keys(check("\x30\x82\x01\x0a garbage", "", key_pem())) == ["cert_missing"]      # DER bytes
    broken = "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
    assert keys(check(broken, chain_pem(), key_pem())) == ["cert_unreadable"]
    assert "cert_unreadable" in keys(check(pem(leaf(days_left=150)), broken, key_pem()))


@pytest.mark.parametrize("label, eku, ku, ok", USES, ids=[u[0] for u in USES])
def test_certificate_must_be_one_for_servers(label, eku, ku, ok):
    c = check(pem(used_leaf(eku, ku, days_left=150)), chain_pem(), key_pem())
    assert keys(c) == ([] if ok else ["not_server"]) and c.ok is ok


def test_a_ca_as_first_certificate_is_named_once():
    k = rsa.generate_private_key(65537, 2048)
    assert keys(check(pem(keyed_leaf(k, ca_flag=True, usage=key_usage("key_cert_sign", "crl_sign"))), chain_pem(),
                      key_text(k))) == ["cert_is_ca"]


def test_chain_problems():
    cert = pem(leaf(days_left=150))
    assert keys(check(cert, "", key_pem())) == ["chain_missing"]
    foreign = pem(leaf(("other.example.net",), days_left=150))
    assert keys(check(cert, chain_pem() + foreign, key_pem())) == ["chain_foreign"]
    selfsigned = leaf(days_left=150, key="ec", self_signed=True)
    assert keys(check(pem(selfsigned), "", key_pem("ec"))) == ["chain_untrusted"]


def test_a_ca_for_clients_only_in_the_chain_is_a_problem():
    """The server certificate itself is fine; clients refuse the path for its CA."""
    from proxykeep.certcheck import TrustStore
    for at in ("inter", "root"):
        cert, inter, root = used_chain([CLIENT], at)
        assert keys(check(pem(cert), pem(inter), key_pem("rsa"), tr=TrustStore((root,), 0, 1))) == ["chain_purpose"]
    cert, inter, root = used_chain([SERVER], "inter")
    assert keys(check(pem(cert), pem(inter), key_pem("rsa"), tr=TrustStore((root,), 0, 1))) == []


def test_key_in_a_certificate_field():
    cert = pem(leaf(days_left=150))
    assert "key_wrong_field" in keys(check(cert + key_pem(), chain_pem(), key_pem()))
    assert "key_wrong_field" in keys(check(cert, chain_pem() + key_pem(), key_pem()))


def test_field_size():
    c = check(pem(leaf(days_left=150)), chain_pem() + " " * upload.MAX_FIELD, key_pem())
    assert keys(c) == ["field_too_large"] and c.problems[0].params == {"field": "chain"}


def test_names():
    lf = leaf(days_left=150)
    c = check(pem(lf), chain_pem(), key_pem())
    assert c.name == f"example.org_{lf.not_valid_before_utc:%Y-%m-%d}"
    assert check(pem(lf), chain_pem(), key_pem(), name="  my\tcert\x00 2027 ").name == "my cert 2027"
    assert keys(check(pem(lf), chain_pem(), key_pem(), name="x" * 101)) == ["name_long"]


def test_hints_from_the_inventory():
    npm = scenario.npm()
    from proxykeep.providers.npm import parse_certificate, parse_proxy_host
    inv = inventory.Inventory(True, False, npm_ok=True)
    inv.hosts, inv.certs, inv.main_cert_id = inventory.build([parse_proxy_host(h) for h in npm.hosts],
                                                             [parse_certificate(c) for c in npm.certs])
    c = check(pem(leaf(days_left=30)), chain_pem(), key_pem(), inv=inv)        # main (26) lives 90 days
    assert c.ok and [h.key for h in c.hints] == ["shorter"]
    main = npm.certs[0]["meta"]["certificate"]                                   # the same certificate again
    c = check(main, chain_pem(), key_pem(), inv=inv)
    assert "duplicate" in [h.key for h in c.hints]
    assert [h.params for h in c.hints if h.key == "duplicate"] == [{"name": "example.org_H2_2026", "id": 26}]
    c = check(pem(leaf(("*.example.com",), days_left=150)), chain_pem(), key_pem(), inv=inv)
    assert [h.key for h in c.hints] == ["covers_none"]


def test_public_text_drops_keys():
    text = pem(leaf(days_left=150)) + key_pem() + chain_pem()
    out = upload.public_text(text)
    assert "PRIVATE KEY" not in out and out.count("BEGIN CERTIFICATE") == 2


def test_secret_never_shows():
    s = Secret(key_pem())
    assert repr(s) == str(s) == f"{s}" == "<redacted>"
    c = check(pem(leaf(days_left=150)), chain_pem(), key_pem())
    assert "PRIVATE" not in repr(c)
    import pickle
    with pytest.raises(TypeError):
        pickle.dumps(s)


def test_extra_certificates_must_be_cross_signs():
    """A certificate with a CA's name but another key (or expired) is not sent; a real
    cross-sign of the root (same key, other issuer) is."""
    from proxykeep.certcheck import TrustStore
    rk, ak, lk, other, oldk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(5))
    root = _ca("Own Root", rk)
    a = _ca("Own A", ak, root, rk)
    lf = keyed_leaf(lk, issuer=a, issuer_key=ak)
    bogus = (x509.CertificateBuilder().subject_name(a.subject)
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Nobody")]))
             .public_key(other.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(NOW - timedelta(days=30)).not_valid_after(NOW - timedelta(days=1))
             .sign(other, hashes.SHA256()))
    old_root = _ca("Old Root", oldk)
    cross = (x509.CertificateBuilder().subject_name(root.subject).issuer_name(old_root.subject)
             .public_key(rk.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=300))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .sign(oldk, hashes.SHA256()))
    tr = TrustStore((root,), 0, 1)
    c = check(pem(lf), pem(a) + pem(bogus), key_text(lk), tr=tr)
    assert c.ok and c.chain_pem == pem(a) and [h.key for h in c.hints] == ["extra_dropped"]
    c = check(pem(lf), pem(a) + pem(cross), key_text(lk), tr=tr)
    assert c.ok and c.chain_pem == pem(a) + pem(cross) and c.hints == []
    # a cross-sign for clients only: the receiver, and a client that follows OpenSSL's rule, refuse the chain with it
    for_clients = (x509.CertificateBuilder().subject_name(root.subject).issuer_name(old_root.subject)
                   .public_key(rk.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=300))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([CLIENT]), critical=False)
                   .sign(oldk, hashes.SHA256()))
    c = check(pem(lf), pem(a) + pem(for_clients), key_text(lk), tr=tr)
    assert c.ok and c.chain_pem == pem(a) and [h.key for h in c.hints] == ["extra_dropped"]
    # and one whose extended key usage cannot be read: left out, never a crash
    unreadable = (x509.CertificateBuilder().subject_name(root.subject).issuer_name(old_root.subject)
                  .public_key(rk.public_key()).serial_number(x509.random_serial_number())
                  .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=300))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                  .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.37"), b"\x04\x01\x00"),
                                 critical=False)
                  .sign(oldk, hashes.SHA256()))
    with pytest.raises(ValueError):
        unreadable.extensions                              # noqa: B018 - what cryptography raises for it
    c = check(pem(lf), pem(a) + pem(unreadable), key_text(lk), tr=tr)
    assert c.ok and c.chain_pem == pem(a) and [h.key for h in c.hints] == ["extra_dropped"]


def test_key_size_limits():
    block = key_pem()
    lines = block.splitlines()
    padded = "\n".join([lines[0], *(lines[1:-1] * 6), lines[-1]])            # > 8 KiB, still one block
    assert len(padded) > upload.MAX_KEY_BLOCK
    c = check(pem(leaf(days_left=150)), chain_pem(), padded)
    assert keys(c) == ["key_large"]
    import time
    start = time.monotonic()
    c = check(pem(leaf(days_left=150)), chain_pem(), "-----BEGIN PRIVATE KEY-----\n" * 2300)
    assert keys(c) == ["key_many"] and time.monotonic() - start < 0.5
    start = time.monotonic()
    c = check(pem(leaf(days_left=150)), chain_pem(), "-----BEGIN PRIVATE KEY-----" + "A" * 60000)
    assert keys(c) == ["key_unreadable"] and time.monotonic() - start < 0.5


def test_name_with_pem_text():
    c = check(pem(leaf(days_left=150)), chain_pem(), key_pem(), name="-----BEGIN PRIVATE KEY----- MIIEvQIBADAN")
    assert keys(c) == ["name_pem"] and "BEGIN" not in c.name
    assert upload.clean_name("a\u202eb\u200bc\u2066d") == "a b c d"


def test_an_extra_certificate_with_an_unreadable_key_is_dropped():
    """A crafted certificate with a CA's name and a key of an unknown curve must not crash
    the check (it is not a cross-sign)."""
    _root, inter, _ = ca()
    k = ec.generate_private_key(ec.SECP256R1())
    bogus = (x509.CertificateBuilder().subject_name(inter.subject)
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Nobody")]))
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=30))
             .sign(k, hashes.SHA256()))
    der = bogus.public_bytes(serialization.Encoding.DER)
    p256 = bytes.fromhex("06082a8648ce3d030107")
    assert der.count(p256) == 1
    odd = x509.load_der_x509_certificate(der.replace(p256, p256[:-1] + b"\x63"))
    with pytest.raises(Exception):  # noqa: B017 - what cryptography raises for the curve
        odd.public_key()
    c = check(pem(leaf(days_left=150)), chain_pem() + pem(odd), key_pem())
    assert c.ok and c.chain_pem == chain_pem() and [h.key for h in c.hints] == ["extra_dropped"]
