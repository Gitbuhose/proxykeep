# SPDX-License-Identifier: GPL-3.0-or-later
"""Chain check before a switch: name *and* signature per step, trust anchors from the
system store and EXTRA_CA_FILE, order and duplicates do not matter; plus the rules for
the target certificate (valid now, valid longer, not the same)."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from proxykeep import certcheck, inventory
from proxykeep.certcheck import TrustStore, load_trust, verify_chain
from proxykeep.config import ConfigError
from proxykeep.providers.npm import parse_certificate

from certgen import CA_USES, CLIENT, PURPOSES, SERVER, ca, chain_pem, leaf, pem, used_chain, used_leaf
from fakes.npm import FakeNpm

NOW = datetime.now(UTC)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn, issuer=None, issuer_key=None, *, days_left=3000, key=None, ca_flag=True, subject=None,
            path_length=None, cert_sign=None, eku=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    subj = subject or _name(cn)
    b = (x509.CertificateBuilder().subject_name(subj).issuer_name(issuer.subject if issuer else subj)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - timedelta(days=10)).not_valid_after(NOW + timedelta(days=days_left)))
    if ca_flag is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ca_flag, path_length=path_length if ca_flag else None),
                            critical=True)
    if cert_sign is not None:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=cert_sign,
                                          crl_sign=cert_sign, encipher_only=False, decipher_only=False),
                            critical=True)
    if eku is not None:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return b.sign(issuer_key or key, hashes.SHA256()), key


def make_leaf(issuer, issuer_key, names=("a.example.org",), days_left=60):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(names[0])).issuer_name(issuer.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=days_left))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(issuer_key, hashes.SHA256()))
    return cert


@pytest.fixture(scope="module")
def pki():
    root, root_key = make_ca("Root A")
    inter, inter_key = make_ca("Inter A", root, root_key)
    other_root, other_key = make_ca("Root B")
    return {"root": root, "root_key": root_key, "inter": inter, "inter_key": inter_key,
            "other_root": other_root, "other_key": other_key, "leaf": make_leaf(inter, inter_key)}


def store(*roots):
    return TrustStore(tuple(roots), len(roots), 0)


def test_ok_with_intermediate(pki):
    r = verify_chain(pki["leaf"], [pki["inter"]], store(pki["root"]), NOW)
    assert r.state == "ok" and r.path == ("a.example.org", "Inter A", "Root A")
    assert not r.reordered and not r.root_dropped


def test_root_in_chain_is_dropped_and_order_does_not_matter(pki):
    r = verify_chain(pki["leaf"], [pki["root"], pki["inter"], pki["inter"]], store(pki["root"]), NOW)
    assert r.state == "ok" and r.root_dropped
    # a longer chain given upside down
    inter2, inter2_key = make_ca("Inter A2", pki["inter"], pki["inter_key"])
    lf = make_leaf(inter2, inter2_key)
    r = verify_chain(lf, [pki["inter"], inter2], store(pki["root"]), NOW)
    assert r.state == "ok" and r.reordered and r.path[1:] == ("Inter A2", "Inter A", "Root A")


def test_missing_chain(pki):
    assert verify_chain(pki["leaf"], [], store(pki["root"]), NOW).state == "missing"


def test_leaf_signed_directly_by_a_trusted_root(pki):
    lf = make_leaf(pki["root"], pki["root_key"])
    assert verify_chain(lf, [], store(pki["root"]), NOW).state == "ok"


def test_right_name_wrong_signature_is_broken(pki):
    fake_inter, _ = make_ca("Inter A", pki["root"], pki["root_key"])      # same name, other key
    r = verify_chain(pki["leaf"], [fake_inter], store(pki["root"]), NOW)
    assert r.state == "broken"


def test_certificate_from_elsewhere_is_foreign(pki):
    stray, _ = make_ca("Stray CA", pki["other_root"], pki["other_key"])
    assert verify_chain(pki["leaf"], [pki["inter"], stray], store(pki["root"]), NOW).state == "foreign"


def test_unknown_root_is_untrusted(pki):
    assert verify_chain(pki["leaf"], [pki["inter"]], store(pki["other_root"]), NOW).state == "untrusted"
    assert verify_chain(pki["leaf"], [pki["inter"], pki["root"]], store(), NOW).state == "untrusted"


def test_intermediate_without_ca_flag_does_not_count(pki):
    not_ca, not_ca_key = make_ca("Inter A", pki["root"], pki["root_key"], ca_flag=False)
    lf = make_leaf(not_ca, not_ca_key)
    assert verify_chain(lf, [not_ca], store(pki["root"]), NOW).state == "broken"


def test_expired_intermediate(pki):
    old, old_key = make_ca("Inter Old", pki["root"], pki["root_key"], days_left=-1)
    lf = make_leaf(old, old_key)
    assert verify_chain(lf, [old], store(pki["root"]), NOW).state == "expired"


def test_self_signed_leaf_needs_extra_ca(pki):
    key = ec.generate_private_key(ec.SECP256R1())
    me = (x509.CertificateBuilder().subject_name(_name("self.example.org")).issuer_name(_name("self.example.org"))
          .public_key(key.public_key()).serial_number(1).not_valid_before(NOW - timedelta(days=1))
          .not_valid_after(NOW + timedelta(days=30))
          .add_extension(x509.SubjectAlternativeName([x509.DNSName("self.example.org")]), critical=False)
          .sign(key, hashes.SHA256()))
    assert verify_chain(me, [], store(pki["root"]), NOW).state == "untrusted"
    assert verify_chain(me, [], store(pki["root"], me), NOW).state == "ok"


def test_cross_signed_root_in_chain_is_fine(pki):
    """Let's Encrypt style: the chain carries the root cross-signed by an older root; the
    trusted root itself ends the path, the cross-sign is left over but belongs to it."""
    cross, _ = make_ca("Root A", pki["other_root"], pki["other_key"], key=pki["root_key"], subject=pki["root"].subject)
    r = verify_chain(pki["leaf"], [pki["inter"], cross], store(pki["root"]), NOW)
    assert r.state == "ok" and r.root_dropped


def test_path_length_constraint(pki):
    """pathLen = how many intermediates may follow (RFC 5280): 0 lets the CA sign only leaves."""
    root0, root0_key = make_ca("Root 0", path_length=0)
    assert verify_chain(make_leaf(root0, root0_key), [], store(root0), NOW).state == "ok"
    inter0, inter0_key = make_ca("Inter below 0", root0, root0_key)
    assert verify_chain(make_leaf(inter0, inter0_key), [inter0], store(root0), NOW).state == "constraints"
    root1, root1_key = make_ca("Root 1", path_length=1)
    inter, inter_key = make_ca("Inter below 1", root1, root1_key)
    assert verify_chain(make_leaf(inter, inter_key), [inter], store(root1), NOW).state == "ok"
    sub, sub_key = make_ca("Sub below 1", inter, inter_key)
    assert verify_chain(make_leaf(sub, sub_key), [sub, inter], store(root1), NOW).state == "constraints"


def test_issuer_needs_cert_sign_in_key_usage(pki):
    no_sign, no_sign_key = make_ca("Inter A", pki["root"], pki["root_key"], cert_sign=False)
    assert verify_chain(make_leaf(no_sign, no_sign_key), [no_sign], store(pki["root"]), NOW).state == "broken"
    signs, signs_key = make_ca("Inter A", pki["root"], pki["root_key"], cert_sign=True)
    assert verify_chain(make_leaf(signs, signs_key), [signs], store(pki["root"]), NOW).state == "ok"


def test_anchor_must_be_a_ca(pki):
    """A self-signed non-CA certificate in EXTRA_CA_FILE trusts itself, not what it signs."""
    plain, plain_key = make_ca("Plain", ca_flag=False)
    assert verify_chain(make_leaf(plain, plain_key), [], store(plain), NOW).state == "untrusted"


def test_second_leaf_in_the_chain_is_foreign(pki):
    twin = make_leaf(pki["inter"], pki["inter_key"])            # same subject as the leaf, other key
    assert verify_chain(pki["leaf"], [pki["inter"], twin], store(pki["root"]), NOW).state == "foreign"


def test_order_never_decides_with_cross_signed_intermediates(pki):
    """Two intermediates with the same name and key: one under the trusted root, one under
    an unknown root. Both orders must find the good path."""
    stranger, stranger_key = make_ca("Root Unknown")
    cross, _ = make_ca("Inter A", stranger, stranger_key, key=pki["inter_key"], subject=pki["inter"].subject)
    for chain in ([pki["inter"], cross], [cross, pki["inter"]]):
        r = verify_chain(pki["leaf"], chain, store(pki["root"]), NOW)
        assert r.state == "ok", chain


def test_crafted_pool_cannot_keep_the_search_busy(pki):
    """Many self-issued twins (same name, same key) sign each other: without a budget the
    search tries every ordering (measured: 14 s with eight)."""
    import time
    key = ec.generate_private_key(ec.SECP256R1())
    twins = [make_ca("Twin", key=key, subject=_name("Twin"))[0] for _ in range(10)]
    lf = make_leaf(twins[0], key)
    t0 = time.monotonic()
    r = verify_chain(lf, twins, store(pki["root"]), NOW)
    assert time.monotonic() - t0 < 2 and r.state != "ok"


def test_self_issued_rollover_does_not_count_for_path_length(pki):
    """RFC 5280: a self-issued CA certificate (new key, same name) is not an intermediate
    for pathLenConstraint."""
    root, old_key = make_ca("Root R", path_length=0)
    new_key = ec.generate_private_key(ec.SECP256R1())
    rollover, _ = make_ca("Root R", root, old_key, key=new_key, subject=root.subject)
    lf = make_leaf(rollover, new_key)
    assert verify_chain(lf, [rollover], store(root), NOW).state == "ok"


def test_load_trust(tmp_path, pki):
    f = tmp_path / "ca.pem"
    f.write_bytes(pki["root"].public_bytes(serialization.Encoding.PEM) * 2)
    t = load_trust(str(f), system=[pki["other_root"]])
    assert (t.system, t.extra, len(t.roots)) == (1, 1, 2)
    with pytest.raises(ConfigError):
        load_trust(str(tmp_path / "missing.pem"), system=[])
    (tmp_path / "empty.pem").write_text("nothing here")
    with pytest.raises(ConfigError):
        load_trust(str(tmp_path / "empty.pem"), system=[])


def test_system_roots_follow_ssl_cert_file(tmp_path, monkeypatch, pki):
    f = tmp_path / "bundle.pem"
    f.write_bytes(pki["root"].public_bytes(serialization.Encoding.PEM) + b"\ngarbage\n")
    monkeypatch.setenv("SSL_CERT_FILE", str(f))
    roots = certcheck.system_roots()
    assert [r.subject for r in roots] == [pki["root"].subject]


# --- the target certificate -------------------------------------------------------------------

def views(*specs):
    """CertViews from (id, cert pem, chain pem) via the real inventory code."""
    f = FakeNpm()
    for cid, cert_pem, chain in specs:
        f.cert(cid, f"c{cid}", cert_pem, chain)
    _hosts, certs, _ = inventory.build([], [parse_certificate(c) for c in f.certs])
    return certs


def test_target_rules():
    trust = store(ca()[0])
    cv = views((1, pem(leaf(days_left=90)), chain_pem()), (2, pem(leaf(days_left=150)), chain_pem()),
               (3, pem(leaf(days_left=-1)), chain_pem()), (4, pem(leaf(days_left=60)), chain_pem()),
               (5, pem(leaf(days_left=200, days_valid=300)), None),
               (6, "-----BEGIN CERTIFICATE-----\nxx\n-----END CERTIFICATE-----", None))
    keys = lambda target, current=cv[1], **kw: [p.key for p in certcheck.check_target(target, current, trust, **kw)[0]]  # noqa: E731
    assert keys(cv[2]) == []
    assert keys(cv[1]) == ["same"]
    assert keys(cv[3]) == ["expired", "shorter"]
    assert keys(cv[4]) == ["shorter"]
    assert keys(cv[4], undo=True) == []                  # undo goes back to the earlier one
    # never to an expired one: deleting (only expired certificates) needs no switch lock
    assert keys(cv[3], undo=True) == ["expired"]
    assert keys(cv[5]) == ["chain_missing"]
    assert keys(cv[6]) == ["unreadable"]
    assert keys(cv[2], None) == []                       # no current certificate: nothing to compare


def test_not_yet_valid_and_untrusted_root():
    trust = store()
    cv = views((1, pem(leaf(days_left=90)), chain_pem()))
    assert [p.key for p in certcheck.check_target(cv[1], None, trust)[0]] == ["chain_untrusted"]
    later = NOW - timedelta(days=500)
    assert "not_yet_valid" in [p.key for p in certcheck.check_target(cv[1], None, store(ca()[0]), later)[0]]


def test_lets_encrypt_without_pem_cannot_be_checked():
    f = FakeNpm()
    c = f.cert(1, "le", None)
    c["provider"], c["meta"] = "letsencrypt", {}
    _, certs, _ = inventory.build([], [parse_certificate(c)])
    assert [p.key for p in certcheck.check_target(certs[1], None, store(ca()[0]))[0]] == ["no_pem"]


@pytest.mark.parametrize("label, eku, ku, ns, ok", PURPOSES, ids=[u[0] for u in PURPOSES])
def test_for_servers(label, eku, ku, ns, ok):
    assert certcheck.for_servers(used_leaf(eku, ku, ns=ns)) is ok
    assert certcheck.for_servers(used_leaf(eku, ku, ns=ns, key="ec")) is ok


@pytest.mark.parametrize("at", ["inter", "root"])
@pytest.mark.parametrize("label, eku, ok", CA_USES, ids=[u[0] for u in CA_USES])
def test_a_ca_of_the_path_must_be_one_for_servers_too(label, eku, ok, at):
    """OpenSSL holds every certificate of the path against its purpose, also the anchor
    (tests/test_receiver.py compares); a CA without an extended key usage is for all."""
    cert, inter, root = used_chain(eku, at)
    assert certcheck.for_servers(cert)
    result = verify_chain(cert, [inter], store(root), NOW)
    assert result.state == ("ok" if ok else "purpose")
    assert result.path == ("app.example.org", "Purpose CA", "Purpose Root")


def test_the_most_telling_fault_of_a_path_for_clients_is_named(pki):
    """One CA with two faults, and several candidates of which none is good: "purpose"
    comes before "expired" on one path, and after it when the paths differ."""
    key = ec.generate_private_key(ec.SECP256R1())
    for_clients, _ = make_ca("Inter P", pki["root"], pki["root_key"], key=key, eku=[CLIENT])
    old_and_for_clients, _ = make_ca("Inter P", pki["root"], pki["root_key"], key=key, eku=[CLIENT], days_left=-1)
    old, _ = make_ca("Inter P", pki["root"], pki["root_key"], key=key, days_left=-1)
    elsewhere, _ = make_ca("Inter P", pki["other_root"], pki["other_key"], key=key)
    short_root, short_key = make_ca("Root 0", path_length=0)
    short, _ = make_ca("Inter P", short_root, short_key, key=key)
    cert = make_leaf(for_clients, key)
    state = lambda *pool, roots=(pki["root"],): verify_chain(cert, list(pool), store(*roots), NOW).state  # noqa: E731
    assert state(old_and_for_clients) == "purpose"
    assert state(for_clients, old) == state(old, for_clients) == "expired"
    assert state(for_clients, elsewhere) == state(elsewhere, for_clients) == "purpose"
    sub_key = ec.generate_private_key(ec.SECP256R1())
    sub, _ = make_ca("Sub P", short, key, key=sub_key)
    sub_for_clients, _ = make_ca("Sub P", for_clients, key, key=sub_key, eku=[CLIENT])
    below = make_leaf(sub, sub_key)
    both = verify_chain(below, [sub, sub_for_clients, short, for_clients], store(short_root, pki["root"]), NOW)
    assert both.state == "purpose"                     # one path breaks a path length, the other is for clients


def test_every_chain_state_has_its_text():
    import json
    from pathlib import Path
    locales = Path(certcheck.__file__).parent / "web" / "locales"
    for lang in ("en", "de"):
        texts = json.loads((locales / f"{lang}.json").read_text(encoding="utf-8"))
        for state in [*certcheck._RANK, "unreadable"]:
            assert "{path}" in texts[f"problem.chain_{state}"] or state in ("missing", "unreadable"), (lang, state)


@pytest.mark.parametrize("broken", ["", "0302", "04020640", "030100", "0303084000", "0382000206", "038102064000"])
def test_a_certificate_type_that_cannot_be_read_is_not_for_servers(broken):
    assert certcheck.for_servers(used_leaf(None, None, ns=bytes.fromhex(broken))) is False


def test_target_must_be_a_server_certificate():
    """A certificate for clients only passes every other check; hosts must never get it."""
    trust = store(ca()[0])
    cv = views((1, pem(leaf(days_left=90)), chain_pem()),
               (2, pem(used_leaf([CLIENT], None, days_left=150)), chain_pem()),
               (3, pem(used_leaf([SERVER], ("digital_signature",), days_left=150)), chain_pem()),
               (4, pem(used_leaf(None, ("crl_sign",), days_left=150)), chain_pem()))
    keys = lambda target, **kw: [p.key for p in certcheck.check_target(target, cv[1], trust, **kw)[0]]  # noqa: E731
    assert keys(cv[2]) == ["not_server"] and keys(cv[4]) == ["not_server"]
    assert keys(cv[2], undo=True) == ["not_server"]
    assert keys(cv[3]) == []
