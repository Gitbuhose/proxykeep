# SPDX-License-Identifier: GPL-3.0-or-later
"""Reading certificates: validity from the certificate, names, level, key, chain."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from proxykeep import certs

from certgen import OV, ca, chain_pem, leaf, pem


def test_read_a_bought_style_wildcard():
    c = leaf(days_left=90, days_valid=199)
    info = certs.read(pem(c))
    assert info.names == ("*.example.org", "example.org")
    assert info.subject_cn == "*.example.org"
    assert info.issuer == "ProxyKeep Tests · Test DV CA R1"
    assert info.level == "DV"
    assert info.key == "RSA 2048"
    assert info.not_after == c.not_valid_after_utc
    assert (info.not_after - info.not_before).days == 199
    assert len(info.sha256) == 95 and info.sha256.count(":") == 31 and info.sha256 == info.sha256.upper()
    assert not info.self_signed
    assert info.days_left() in (89, 90)
    assert not info.expired()


def test_level_key_and_self_signed():
    assert certs.read(pem(leaf(policy=OV))).level == "OV"
    assert certs.read(pem(leaf(policy=None))).level is None
    assert certs.read(pem(leaf(key="ec"))).key == "EC P-256"
    assert certs.read(pem(leaf(self_signed=True))).self_signed


def test_days_left_and_light():
    info = certs.read(pem(leaf(days_left=10)))
    now = info.not_after - timedelta(days=13, hours=1)
    assert info.days_left(now) == 13 and certs.light(13) == "danger"
    assert info.days_left(info.not_after - timedelta(days=14)) == 14 and certs.light(14) == "warn"
    assert certs.light(29) == "warn" and certs.light(30) == "ok"
    assert info.days_left(info.not_after + timedelta(seconds=1)) == -1
    assert info.expired(info.not_after) and not info.expired(info.not_after - timedelta(seconds=1))


def test_first_certificate_counts_and_garbage_is_none():
    first, second = leaf(("a.example.org",)), leaf(("b.example.org",))
    assert certs.read(pem(first) + pem(second)).names == ("a.example.org",)
    assert certs.read(None) is None
    assert certs.read("") is None
    assert certs.read("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----") is None
    assert certs.read("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----") is None


@pytest.mark.parametrize(("pattern", "domain", "ok"), [
    ("*.example.org", "a.example.org", True),
    ("*.example.org", "A.Example.ORG.", True),
    ("*.example.org", "example.org", False),
    ("*.example.org", "a.b.example.org", False),
    ("*.example.org", "*.example.org", True),         # same text
    ("example.org", "example.org", True),
    ("example.org", "www.example.org", False),
    ("*.example.org", ".example.org", False),
])
def test_name_matches(pattern, domain, ok):
    assert certs.name_matches(pattern, domain) is ok


def test_covers():
    info = certs.read(pem(leaf()))
    assert info.covers("www.example.org") and info.covers("example.org")
    assert not info.covers("a.b.example.org") and not info.covers("example.net")


def test_chain_state():
    good = pem(leaf())
    root, inter, _ = ca()
    assert certs.chain_state(good, chain_pem()) == ("ok", 1)
    assert certs.chain_state(good, chain_pem() + pem(root)) == ("ok", 2)
    assert certs.chain_state(good, None) == ("missing", 0)
    assert certs.chain_state(good, "  ") == ("missing", 0)
    assert certs.chain_state(good, pem(root)) == ("mismatch", 1)               # skips the intermediate
    assert certs.chain_state(good, pem(root) + pem(inter)) == ("mismatch", 2)  # wrong order
    assert certs.chain_state(good, "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----") == ("unreadable", 0)
    assert certs.chain_state(None, chain_pem()) == ("unreadable", 1)


def test_expiry_comes_from_the_certificate_not_from_npm():
    """NPM's expires_on is measured one hour off; the certificate is the truth."""
    c = leaf(days_left=30)
    assert certs.read(pem(c)).not_after == c.not_valid_after_utc
    assert certs.read(pem(c)).not_after.tzinfo == UTC
    assert certs.read(pem(c)).not_after > datetime.now(UTC)


def test_one_unreadable_block_rejects_the_whole_text():
    bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    one = pem(leaf())
    assert certs.read(one + bad) is None
    assert certs.pem_blocks("x" + one + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----") == [one.strip()]


@pytest.mark.parametrize("exc", [UnsupportedAlgorithm("unknown curve"), x509.DuplicateExtension("twice", None)])
def test_what_cryptography_cannot_handle_does_not_escape(monkeypatch, exc):
    """An unknown key type or a duplicate extension must turn into "unreadable", not a 500."""
    def boom(_cert):
        raise exc
    monkeypatch.setattr(certs, "info", boom)
    assert certs.read(pem(leaf())) is None


def test_unsupported_key_shows_a_question_mark(monkeypatch):
    c = leaf()

    class Odd:
        def __getattr__(self, name):
            return getattr(c, name)

        def public_key(self):
            raise UnsupportedAlgorithm("unknown key type")

    assert certs._key_text(Odd()) == "?"


def test_chain_in_the_certificate_field_and_a_chain_repeating_the_leaf():
    good = pem(leaf())
    root, _inter, _ = ca()
    assert certs.chain_state(good + chain_pem(), None) == ("ok", 1)          # full chain in one field
    assert certs.chain_state(good, good + chain_pem()) == ("ok", 1)          # chain starts with the leaf
    assert certs.chain_state(good, good) == ("missing", 0)
    assert certs.chain_state(good, "not a pem at all") == ("unreadable", 0)
