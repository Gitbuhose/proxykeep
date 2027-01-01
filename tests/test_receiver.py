# SPDX-License-Identifier: GPL-3.0-or-later
"""The generic receiver (stage 3c, proxykeep/target/proxykeep-receive), run as the program it is:
stdin, settings in a temporary folder, one line and an exit code. The CI runs these tests
also with the oldest Python it supports (PROXYKEEP_TEST_RECEIVER_PYTHON)."""

from __future__ import annotations

import fcntl
import ipaddress
import os
import re
import runpy
import select
import ssl
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_sshpush_sshd import SSHD, _target, sshd  # noqa: F401 - fixture

from proxykeep import certcheck, sshpush
from proxykeep.secret import Secret

from certgen import CA_USES, PURPOSES, ca, chain_pem, key_pem, leaf, pem, root_pem, used_chain, used_leaf

SCRIPT = Path(__file__).parent.parent / "proxykeep" / "target" / "proxykeep-receive"
PYTHON = os.environ.get("PROXYKEEP_TEST_RECEIVER_PYTHON") or sys.executable
MODULE = runpy.run_path(str(SCRIPT), run_name="receiver")            # constants and small functions


class Site:
    def __init__(self, tmp_path):
        self.dir = tmp_path / "tls"
        self.dir.mkdir()
        self.conf = tmp_path / "receive.conf"
        self.log = tmp_path / "reload.log"
        self.reload = tmp_path / "reload.sh"
        self.reload_does("exit 0")
        self.settings()

    def settings(self, text=None, **values):
        values = {"fullchain": self.dir / "full.pem", "key": self.dir / "key.pem", **values}
        self.conf.write_text(text if text is not None else "[receive]\n" + "".join(
            f"{k} = {v}\n" for k, v in values.items() if v is not None))
        self.conf.chmod(0o600)

    def reload_does(self, text):
        self.reload.write_text(f"#!/bin/sh\necho run >> {self.log}\n{text}\n")
        self.reload.chmod(0o755)

    @property
    def reloads(self):
        return len(self.log.read_text().splitlines()) if self.log.exists() else 0

    def command(self, *args):
        return [PYTHON, "-I", str(SCRIPT), "--config", str(self.conf), *args]

    def run(self, data, *args):
        data = data.encode() if isinstance(data, str) else data
        r = subprocess.run(self.command(*args), input=data, capture_output=True, timeout=60)
        assert r.stderr == b"" and r.stdout.count(b"\n") == 1 and re.fullmatch(rb"[ -~]{1,200}\n", r.stdout)
        return r.returncode, r.stdout.decode().rstrip("\n")

    def names(self):
        return sorted(os.listdir(self.dir))

    def content(self):
        return {n: (self.dir / n).read_bytes() for n in self.names()}


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


def answer(cert):
    return f"{cert.not_valid_after_utc:%Y-%m-%dT%H:%M:%SZ} {cert.fingerprint(hashes.SHA256()).hex()}"


def full(cert, key="rsa"):
    return pem(cert) + chain_pem() + key_pem(key)


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def make(key=None, *, issuer=None, issuer_key=None, names=("a.example.org",), start=-1, end=90, ca_cert=None, eku=None,
         cn="made", tamper=False):
    """A certificate with any key and issuer; (certificate, key)."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + timedelta(days=start)).not_valid_after(now + timedelta(days=end)))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName(list(
            n if isinstance(n, x509.GeneralName) else x509.DNSName(n) for n in names)), critical=False)
    if ca_cert is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ca_cert, path_length=None), critical=True)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return b.sign(issuer_key or key, None if isinstance(key, ed25519.Ed25519PrivateKey) and not issuer_key
                  else hashes.SHA256()), key


def made_key(key, fmt=serialization.PrivateFormat.PKCS8, password=None):
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, fmt, enc).decode()


# --- installing ------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["rsa", "ec"])
def test_install_then_unchanged(site, kind):
    cert = leaf(key=kind)
    site.settings(reload=site.reload)
    assert site.run(full(cert, kind)) == (0, f"ok {answer(cert)}")
    assert site.content() == {"full.pem": (pem(cert) + chain_pem()).encode(), "key.pem": key_pem(kind).encode()}
    assert (mode(site.dir / "key.pem"), mode(site.dir / "full.pem")) == (0o600, 0o644)
    assert site.reloads == 1
    before = {n: (site.dir / n).stat().st_mtime_ns for n in site.names()}
    assert site.run(full(cert, kind)) == (0, f"unchanged {answer(cert)}")
    assert before == {n: (site.dir / n).stat().st_mtime_ns for n in site.names()} and site.reloads == 1


def test_proxykeep_understands_the_answers(site):
    """Both ends of the contract, the line and the exit code."""
    old, new = leaf(days_left=50), leaf(days_left=90)
    for payload, want in [(full(old), ("green", "ok")), (full(old), ("green", "unchanged")),
                          (full(new), ("green", "ok")), (full(old), ("red", "refused"))]:
        code, line = site.run(payload)
        o = sshpush.interpret(code, line.encode() + b"\n")
        assert (o.color, o.kind) == want
    site.settings("")
    code, line = site.run(full(new))
    assert (sshpush.interpret(code, line.encode() + b"\n").kind, code) == ("error", 2)


def test_parts_owner_modes_and_one_previous_version(site):
    site.settings(cert=site.dir / "cert.pem", chain=site.dir / "chain.pem", key_mode="640", cert_mode="0444")
    certs = [leaf(days_left=d) for d in (50, 60, 70)]
    for c in certs:
        assert site.run(full(c))[0] == 0
    got = site.content()
    assert got["cert.pem"] == pem(certs[2]).encode() and got["chain.pem"] == chain_pem().encode()
    assert got["cert.pem.prev"] == pem(certs[1]).encode()
    assert site.names() == sorted(f"{n}.pem{p}" for n in ("full", "key", "cert", "chain") for p in ("", ".prev"))
    assert mode(site.dir / "key.pem") == mode(site.dir / "key.pem.prev") == 0o640
    assert mode(site.dir / "cert.pem") == mode(site.dir / "full.pem") == 0o444


def test_owner(site):
    """Named in the settings, else the one of the file replaced; a change of the settings counts.
    Without root only the group can be given away, to another group of this user (the CI runs
    this test as root as well)."""
    me = (os.geteuid(), os.getegid())
    other = (10001, 10002) if me[0] == 0 else (me[0], next((g for g in os.getgroups() if g != me[1]), me[1]))

    def owner(name):
        st = (site.dir / name).stat()
        return st.st_uid, st.st_gid
    site.settings(owner=other[0], group=other[1])
    cert = leaf(days_left=50)
    site.run(full(cert))
    assert owner("key.pem") == owner("full.pem") == other
    site.settings()
    assert site.run(full(cert))[1].startswith("unchanged ")
    site.run(full(leaf(days_left=60)))
    assert owner("key.pem") == other
    site.settings(owner=me[0], group=me[1])
    assert site.run(full(leaf(days_left=70)))[1].startswith("ok ")
    assert owner("key.pem") == me and owner("key.pem.prev") == other


def test_changed_settings_are_applied_to_the_same_pair(site):
    cert = leaf()
    site.run(full(cert))
    site.settings(key_mode="640")
    assert site.run(full(cert)) == (0, f"ok {answer(cert)}")
    assert mode(site.dir / "key.pem") == 0o640
    site.settings(key_mode="640", cert=site.dir / "cert.pem")
    assert site.run(full(cert)) == (0, f"ok {answer(cert)}")
    assert (site.dir / "cert.pem").read_text() == pem(cert)


def test_same_pair_installed_by_hand(site):
    """Other line breaks and text around the blocks make no difference."""
    cert = leaf()
    (site.dir / "full.pem").write_text("subject: x\n" + (pem(cert) + chain_pem()).replace("\n", "\r\n"))
    (site.dir / "key.pem").write_text(key_pem())
    (site.dir / "full.pem").chmod(0o644)
    (site.dir / "key.pem").chmod(0o600)
    assert site.run(full(cert)) == (0, f"unchanged {answer(cert)}")


def test_order_and_line_breaks_of_the_input(site):
    cert = leaf()
    text = key_pem() + "\n\n" + pem(cert).replace("\n", "\r\n") + chain_pem() + root_pem() + " \n"
    assert site.run(text) == (0, f"ok {answer(cert)}")
    assert (site.dir / "full.pem").read_text() == pem(cert) + chain_pem() + root_pem()


def test_traditional_key_format(site):
    assert site.run(pem(leaf()) + chain_pem() + key_pem(fmt="traditional"))[0] == 0
    assert "BEGIN RSA PRIVATE KEY" in (site.dir / "key.pem").read_text()


# --- what is refused -------------------------------------------------------------------------------

def refusals():
    root, inter, inter_key = ca()
    good = pem(leaf())
    enc = key_pem_encrypted()
    small, small_key = make(rsa.generate_private_key(65537, 1024), issuer=inter, issuer_key=inter_key)
    p521, p521_key = make(ec.generate_private_key(ec.SECP521R1()), issuer=inter, issuer_key=inter_key)
    ed, ed_key = make(ed25519.Ed25519PrivateKey.generate(), issuer=inter, issuer_key=inter_key)
    client, client_key = make(issuer=inter, issuer_key=inter_key, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
    early, early_key = make(issuer=inter, issuer_key=inter_key, start=1)
    noca, noca_key = make(ca_cert=False, issuer=inter, issuer_key=inter_key, cn="no ca")
    under, under_key = make(issuer=noca, issuer_key=noca_key)
    fake, fake_key = make(ca_cert=True, cn="x")                      # the intermediate's name, another key
    fake = (x509.CertificateBuilder().subject_name(inter.subject).issuer_name(inter.subject)
            .public_key(fake_key.public_key()).serial_number(5).not_valid_before(inter.not_valid_before_utc)
            .not_valid_after(inter.not_valid_after_utc)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(fake_key, hashes.SHA256()))
    oldca, oldca_key = make(ca_cert=True, issuer=root, issuer_key=None, cn="old ca", start=-90, end=-1)
    below, below_key = make(issuer=oldca, issuer_key=oldca_key)
    cross, _key = make(issuer=noca, issuer_key=noca_key, cn="cross")          # the intermediate's name and key,
    cross = (x509.CertificateBuilder().subject_name(inter.subject).issuer_name(x509.Name([      # another root
        x509.NameAttribute(NameOID.COMMON_NAME, "other root")])).public_key(inter_key.public_key()).serial_number(7)
        .not_valid_before(inter.not_valid_before_utc).not_valid_after(inter.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(fake_key, hashes.SHA256()))
    der = bytearray(leaf(self_signed=True).public_bytes(serialization.Encoding.DER))
    der[-1] ^= 1                                                      # the signature
    forged = x509.load_der_x509_certificate(bytes(der))
    odd_key = ec.generate_private_key(ec.SECP256R1())                  # a names extension that is no DER
    odd = (x509.CertificateBuilder().subject_name(root.subject).issuer_name(inter.subject)
           .public_key(odd_key.public_key()).serial_number(9).not_valid_before(datetime.now(UTC))
           .not_valid_after(datetime.now(UTC) + timedelta(days=9))
           .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.17"), b"\x30\x05\x82"), False)
           .sign(inter_key, hashes.SHA256()))
    broken = good.replace(good[200:204], "AAAA", 1)
    return {
        "empty": ("", "0 certificate(s) and 0 key(s)"),
        "no key": (good + chain_pem(), "2 certificate(s) and 0 key(s)"),
        "two keys": (full(leaf()) + key_pem(), "2 certificate(s) and 2 key(s)"),
        "text between": (good + "hello\n" + key_pem(), "complete PEM blocks"),
        "cut off": (full(leaf())[:-30], "complete PEM blocks"),
        "not ascii": (b"\xff\xfe" + good.encode(), "not PEM text"),
        "encrypted": (good + chain_pem() + enc, "neither a certificate nor an unencrypted key: ENCRYPTED PRIVATE KEY"),
        "old encrypted": (good + key_pem_encrypted(serialization.PrivateFormat.TraditionalOpenSSL), "has a password"),
        "other block": (good + key_pem() + "-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n",
                        "DH PARAMETERS"),
        "bad base64": (good + "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n",
                       "PEM block 2 is damaged"),
        "bad key": (good + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                    "one of the two is damaged"),
        "bad certificate": ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" + key_pem(),
                            "certificate 1 cannot be read"),
        "changed certificate": (broken + chain_pem() + key_pem(), ""),
        "other key": (good + chain_pem() + key_pem("ec"), "does not belong"),
        "chain order": (good + root_pem() + chain_pem() + key_pem(), "certificate 1 is not signed by the next one"),
        "foreign at the end": (good + chain_pem() + pem(noca) + key_pem(), "certificate 2 is not signed"),
        "same name, other key": (good + pem(fake) + key_pem(), "certificate 1 is not signed"),
        "issuer is no CA": (pem(under) + pem(noca) + made_key(under_key),
                            "up to certificate 2 (invalid CA certificate)"),
        "CA first": (chain_pem() + root_pem() + key_pem(), "is a CA certificate"),
        "expired": (full(leaf(days_left=-1)), "certificate 1 expired on "),
        "expired CA": (pem(below) + pem(oldca) + made_key(below_key), "certificate 2 expired on "),
        "not yet": (pem(early) + chain_pem() + made_key(early_key), "certificate 1 is valid only from "),
        "client only": (pem(client) + chain_pem() + made_key(client_key), "not one for servers"),
        "RSA 1024": (pem(small) + chain_pem() + made_key(small_key), "RSA key with 1024 bits"),
        "P-521": (pem(p521) + chain_pem() + made_key(p521_key), "key type not accepted"),
        "Ed25519": (pem(ed) + chain_pem() + made_key(ed_key), "key type not accepted"),
        "broken names": (pem(odd) + chain_pem() + made_key(odd_key), ""),
        "leaf twice": (good * 2 + chain_pem() + key_pem(), "certificate 2 is there twice"),
        "intermediate twice": (good + chain_pem() * 2 + key_pem(), "certificate 3 is there twice"),
        "leaf at the end": (good + chain_pem() + good + key_pem(), "certificate 3 is there twice"),
        "second way up": (good + chain_pem() + pem(cross) + key_pem(), "certificate 2 is not signed by the next one"),
        "self-signed, changed": (pem(forged) + key_pem(), "certificate 1 is not signed"),
        "nine certificates": (good + chain_pem() * 8 + key_pem(), "more than 9 PEM blocks"),
        "large": (full(leaf()) + "\n" * 65536, "more than 64 KiB"),
        "large key": (good + "-----BEGIN PRIVATE KEY-----\n" + "AAAA" * 1024 + "\n-----END PRIVATE KEY-----\n",
                      "the key is too large"),
    }


def key_pem_encrypted(fmt=serialization.PrivateFormat.PKCS8):
    key = serialization.load_pem_private_key(key_pem().encode(), None)
    return made_key(key, fmt, b"secret")


REFUSALS = refusals()


@pytest.mark.parametrize("case", REFUSALS)
def test_refused_and_nothing_written(site, case):
    data, text = REFUSALS[case]
    code, line = site.run(data)
    assert code == 1 and line.startswith("refused: ") and text in line
    assert site.names() == []


def test_clock_skew(site):
    _root, inter, inter_key = ca()
    cert, key = make(issuer=inter, issuer_key=inter_key, start=4 / 1440)
    assert site.run(pem(cert) + chain_pem() + made_key(key))[0] == 0


@pytest.mark.parametrize(("names", "missing"), [
    ("ck.example.org", None), ("CK.example.org. example.org", None), ("a.ck.example.org", "a.ck.example.org"),
    ("*.example.org", None), ("ck.example.org, other.example.net", "other.example.net"), ("org", "org"),
    ("192.0.2.5 2001:db8::5", None), ("192.0.2.6", "192.0.2.6"),
])
def test_names(site, names, missing):
    _root, inter, inter_key = ca()
    ips = [x509.IPAddress(ipaddress.ip_address(a)) for a in ("192.0.2.5", "2001:db8::5")]
    cert, key = make(issuer=inter, issuer_key=inter_key, names=("*.example.org", "example.org", *ips))
    site.settings(names=names)
    code, line = site.run(pem(cert) + chain_pem() + made_key(key))
    assert code == (1 if missing else 0) and (not missing or f"does not cover {missing} (it has *.example.org" in line)


def test_shorter_than_installed(site):
    new, old = leaf(days_left=90), leaf(days_left=50)
    site.run(full(new))
    before = site.content()
    code, line = site.run(full(old))
    assert code == 1 and "before the installed one" in line and "--force" in line and site.content() == before
    assert site.run(full(old), "--force") == (0, f"ok {answer(old)}")


def test_placeholder_certificate_does_not_count(site):
    """The self-signed one a package installs is often valid for ten years."""
    cert, key = make(end=3650)
    (site.dir / "full.pem").write_text(pem(cert))
    (site.dir / "key.pem").write_text(made_key(key))
    assert site.run(full(leaf()))[0] == 0
    assert (site.dir / "full.pem.prev").read_text() == pem(cert)


def test_unreadable_installed_certificate_is_replaced(site):
    (site.dir / "full.pem").write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    assert site.run(full(leaf()))[0] == 0


# --- reload ----------------------------------------------------------------------------------------

def test_failed_reload_keeps_the_files_and_is_made_up_for(site):
    """Red with the reason; the same pair again runs the reload instead of `unchanged`."""
    site.settings(reload=f"{site.reload} 'a b'")
    site.reload_does("echo starting; echo \"bad config $1\" >&2; exit 3")
    cert = leaf()
    for _ in range(2):
        code, line = site.run(full(cert))
        assert (code, line) == (2, "error: reload failed (exit 3); the new files are installed: bad config a b")
        assert (site.dir / "full.pem").read_text() == pem(cert) + chain_pem()
    site.reload_does("exit 0")
    assert site.run(full(cert)) == (0, f"ok {answer(cert)}")
    assert site.run(full(cert)) == (0, f"unchanged {answer(cert)}")
    assert site.reloads == 3 and site.names() == ["full.pem", "key.pem"]


def test_reload_that_does_not_end(site, tmp_path):
    """Killed with its children; shortened here, the script's own limit is 30 s."""
    short = tmp_path / "receive"
    short.write_text(SCRIPT.read_text().replace("RELOAD_TIMEOUT = 30", "RELOAD_TIMEOUT = 1"))
    site.settings(reload=site.reload)
    site.reload_does("sleep 60 & echo $! > " + str(tmp_path / "pid") + "; wait")
    cmd = [PYTHON, "-I", str(short), "--config", str(site.conf)]
    r = subprocess.run(cmd, input=full(leaf()).encode(), capture_output=True, timeout=20)
    assert r.returncode == 2 and b"no end within 1 s" in r.stdout
    pid = int((tmp_path / "pid").read_text())
    time.sleep(0.2)
    state = Path(f"/proc/{pid}/stat")
    assert not state.exists() or state.read_text().split(") ")[1].startswith("Z")


def test_reload_that_leaves_a_process_behind(site):
    site.settings(reload=site.reload)
    site.reload_does("sleep 20 &\nexit 0")
    start = time.monotonic()
    assert site.run(full(leaf()))[0] == 0 and time.monotonic() - start < 10


def test_reload_has_a_clean_environment(site, tmp_path):
    site.settings(reload=site.reload)
    site.reload_does(f"env > {tmp_path}/env; cat > {tmp_path}/stdin; umask > {tmp_path}/umask")
    site.run(full(leaf()))
    env = dict(line.split("=", 1) for line in (tmp_path / "env").read_text().splitlines())
    assert env["PATH"].startswith("/usr/local/sbin:")
    assert set(env) <= {"PATH", "HOME", "LC_ALL", "PWD", "OLDPWD", "SHLVL", "_"}             # the last four: the shell
    assert (tmp_path / "stdin").read_text() == ""
    shell = subprocess.run(["sh", "-c", "umask"], capture_output=True, text=True, check=True).stdout
    assert (tmp_path / "umask").read_text() == shell                                         # not a stricter one


# --- problems on the target --------------------------------------------------------------------------

@pytest.mark.parametrize(("text", "want"), [
    ("", "exactly one section"), ("[other]\n", "exactly one section"), ("nonsense", "receive.conf: "),
    ("[receive]\nkey = /k\n", "fullchain and key are needed"),
    ("[receive]\nfullchain = a\nkey = /k\n", "a is no absolute"),
    ("[receive]\nfullchain = /x/k\nkey = /x/./k\n", "same path"),
    ("[receive]\nfullchain=/f\nkey=/k\nmode=1\n", "unknown: mode"),
    ("[receive]\nfullchain=/x/k.prev\nkey=/x/k\n", "used for the other"),
    ("[receive]\nfullchain=/f\nkey=/k\nowner=\u00b2\n", "owner ? does not exist"),
    ("[receive]\nfullchain=/f\nkey=/k\nowner=no-such-user\n", "owner no-such-user does not exist"),
    ("[receive]\nfullchain=/f\nkey=/k\nkey_mode=644\n", "key_mode 644"),
    ("[receive]\nfullchain=/f\nkey=/k\ncert_mode=666\n", "cert_mode 666"),
    ("[receive]\nfullchain=/f\nkey=/k\nkey_mode=200\n", "key_mode 200"),
    ("[receive]\nfullchain=/f\nkey=/k\nreload=/no/such x\n", "/no/such is not there"),
    ("[receive]\nfullchain=/f\nkey=/k\nreload='x\n", "reload: No closing quotation"),
    ("[receive]\nfullchain=/no/folder/f\nkey=/no/folder/k\n", "/no/folder: No such file"),
])
def test_settings_problems(site, text, want):
    site.settings(text)
    code, line = site.run(full(leaf()))
    assert code == 2 and line.startswith("error: ") and want in line
    assert site.run("", "--check")[0] == 2


def test_comment_behind_a_value(site):
    site.settings(reload=f"{site.reload} 'a#b' # why", key_mode="640   # for the group")
    site.reload_does(f'echo "$#$1" > {site.dir.parent}/args')
    assert site.run(full(leaf()))[0] == 0
    assert (site.dir.parent / "args").read_text() == "1a#b\n" and mode(site.dir / "key.pem") == 0o640


def test_large_and_long(site):
    """A pair larger than a small pipe, an installed file larger than any certificate, and an
    answer cut to what ProxyKeep shows."""
    _root, inter, inter_key = ca()
    many = [f"host-{i:03}.a-rather-long-name.example.org" for i in range(250)]
    cert, key = make(rsa.generate_private_key(65537, 4096), issuer=inter, issuer_key=inter_key, names=many)
    data = pem(cert) + chain_pem() + made_key(key)
    assert len(data) > 12000
    site.settings(names="b.example.org")
    code, line = site.run(data)
    assert code == 1 and len(line) == 200 and "does not cover b.example.org" in line
    site.settings()
    assert site.run(data)[0] == 0
    (site.dir / "full.pem").write_bytes(b"x" * (MODULE["MAX_FILE"] + 1))
    assert "too large" in site.run(data)[1]


def test_small_pipes(site, tmp_path):
    """As for a user over the kernel's pipe limit: 4 KiB, and the pair has more."""
    path = tmp_path / "receive"
    text = SCRIPT.read_text()
    assert text.count("out, into = os.pipe()\n") == 1
    path.write_text(text.replace(
        "out, into = os.pipe()\n", "out, into = os.pipe()\n        fcntl.fcntl(out, 1031, 4096)\n"))
    _root, inter, inter_key = ca()
    cert, key = make(issuer=inter, issuer_key=inter_key, names=[f"host-{i:03}.example.org" for i in range(300)])
    cmd = [PYTHON, "-I", str(path), "--config", str(site.conf)]
    r = subprocess.run(cmd, input=(pem(cert) + chain_pem() + made_key(key)).encode(), capture_output=True, timeout=20)
    assert r.stdout.startswith(b"ok ")


@pytest.mark.parametrize("level", [0, 1, 3])
def test_policy_of_the_machine_does_not_count(site, tmp_path, monkeypatch, level):
    """An OpenSSL security level set for the system neither refuses nor allows more."""
    conf = tmp_path / "openssl.cnf"
    conf.write_text("openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"
                    f"CipherString = DEFAULT:@SECLEVEL={level}\n")
    monkeypatch.setenv("OPENSSL_CONF", str(conf))
    assert site.run(full(leaf()))[0] == 0
    root, _inter, _key = ca()
    weak, weak_key = make(rsa.generate_private_key(65537, 1024), ca_cert=True, cn="weak")
    cert, key = make(issuer=weak, issuer_key=weak_key)
    code, line = site.run(pem(cert) + pem(weak) + made_key(key))
    assert code == 1 and "key too weak" in line


def test_names_that_differ_only_in_form(site):
    """Issuer and subject in another string type, case or spacing are the same name."""
    def name(text, kind):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text, _type=kind)])
    utf8, printable = x509.name._ASN1Type.UTF8String, x509.name._ASN1Type.PrintableString
    key, ca_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    now = datetime.now(UTC)

    def build(subject, issuer, public, is_ca):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=9))
                .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.example.org")]), critical=False)
                .sign(ca_key, hashes.SHA256()))
    top = build(name("My  CA", utf8), name("My  CA", utf8), ca_key.public_key(), True)
    cert = build(name("x", utf8), name("my ca", printable), key.public_key(), False)
    assert site.run(pem(cert) + pem(top) + made_key(key))[0] == 0


def test_settings_owner_and_mode(site):
    site.conf.chmod(0o620)
    assert "writable only by its owner" in site.run(full(leaf()))[1] and site.names() == []
    if os.geteuid() == 0:                                     # the CI runs this test as root as well
        site.conf.chmod(0o600)
        os.chown(site.conf, 10001, 0)
        assert "must belong to root" in site.run(full(leaf()))[1] and site.names() == []


def test_missing_settings(site):
    site.conf.unlink()
    assert "--init writes one" in site.run(full(leaf()))[1]


def test_chain_file_without_chain(site):
    site.settings(chain=site.dir / "chain.pem")
    code, line = site.run(pem(leaf()) + key_pem())
    assert code == 1 and "want a chain file" in line and site.names() == []


@pytest.mark.parametrize("kind", ["link", "dangling", "folder", "fifo"])
def test_target_that_is_no_file(site, tmp_path, kind):
    path, other = site.dir / "key.pem", tmp_path / "other"
    if kind == "link":
        other.write_text("keep")
    if kind in ("link", "dangling"):
        path.symlink_to(other)
    elif kind == "folder":
        path.mkdir()
    else:
        os.mkfifo(path)
    code, line = site.run(full(leaf()))
    assert code == 2 and "is a link or no file" in line and site.names() == ["key.pem"]
    assert other.exists() == (kind == "link") and (kind != "link" or other.read_text() == "keep")


@pytest.mark.parametrize("reload", [False, True])
def test_failure_while_preparing_changes_nothing(site, reload):
    """The second file cannot be written: the first one is not replaced either."""
    site.settings(reload=site.reload if reload else None)
    site.run(full(leaf(days_left=50)))
    before = site.content()
    (site.dir / ".full.pem.pk-new").mkdir()
    code, line = site.run(full(leaf(days_left=90)))
    (site.dir / ".full.pem.pk-new").rmdir()
    assert code == 2 and site.content() == before
    assert line.startswith(f"error: writing {site.dir}/full.pem failed (") and line.endswith("; nothing changed")


def failing(site, name):
    """The script with a rename that fails when `name` is to be replaced."""
    path = site.conf.parent / f"receive-{name}"
    text = SCRIPT.read_text()
    old = "        self._rename(self.new, self.name)\n"
    assert text.count(old) == 1
    path.write_text(text.replace(old, old.replace("self.new,", f"self.new + 'x' * (self.name == '{name}'),")))
    return [PYTHON, "-I", str(path), "--config", str(site.conf)]


@pytest.mark.parametrize("name", ["key.pem", "chain.pem", "full.pem"])
@pytest.mark.parametrize("state", ["first", "other key", "same key", "only modes"])
def test_failed_rename_is_taken_back(site, state, name):
    """Files, modes, previous versions and the reload marker: all as before."""
    site.settings(chain=site.dir / "chain.pem", reload=site.reload)
    if state != "first":
        site.run(full(leaf(days_left=40, key="ec"), "ec"))
        site.run(full(leaf(days_left=50, key="ec"), "ec"))
    data = full(leaf(days_left=90)) if state in ("first", "other key") else full(leaf(days_left=90, key="ec"), "ec")
    if state == "only modes":
        data = "".join((site.dir / n).read_text() for n in ("full.pem", "key.pem"))
        site.settings(chain=site.dir / "chain.pem", reload=site.reload, key_mode="640", cert_mode="444")
    before, modes, reloads = site.content(), {n: mode(site.dir / n) for n in site.names()}, site.reloads
    r = subprocess.run(failing(site, name), input=data.encode(), capture_output=True, timeout=20)
    line = r.stdout.decode().strip()
    assert line == f"error: writing {site.dir}/{name} failed (No such file or directory); nothing changed"
    assert site.content() == before and modes == {n: mode(site.dir / n) for n in site.names()}
    assert site.reloads == reloads
    assert site.run(data)[1].startswith("ok ") and site.reloads == reloads + 1


def test_reload_still_due_after_a_failed_delivery(site):
    """The reload of the pair before failed; a delivery that fails as well must not forget it."""
    site.settings(reload=site.reload)
    site.reload_does("exit 1")
    old = full(leaf(days_left=50))
    assert site.run(old)[0] == 2
    site.reload_does("exit 0")
    new = full(leaf(days_left=90)).encode()
    r = subprocess.run(failing(site, "full.pem"), input=new, capture_output=True, timeout=20)
    assert b"nothing changed" in r.stdout and site.reloads == 1
    assert site.run(old)[1].startswith("ok ") and site.reloads == 2


def test_file_that_cannot_be_put_back_is_named(site):
    """All others are put back; the next delivery makes up for it, with the reload."""
    site.settings(cert=site.dir / "cert.pem", chain=site.dir / "chain.pem", reload=site.reload)
    old, new = leaf(days_left=50, key="ec"), leaf(days_left=90)
    site.run(full(old, "ec"))
    cmd = failing(site, "full.pem")
    path = Path(cmd[2])
    text = path.read_text()
    put = "            self._rename(self.old, self.name)\n"
    assert text.count(put) == 1
    path.write_text(text.replace(put, put.replace("self.old,", "self.old + 'x' * (self.name == 'cert.pem'),")))
    line = subprocess.run(cmd, input=full(new).encode(), capture_output=True, timeout=20).stdout.decode().strip()
    assert line.endswith("; new already: cert.pem; deliver again")
    assert (site.dir / "cert.pem").read_text() == pem(new) and (site.dir / "key.pem").read_text() == key_pem("ec")
    assert site.run(full(new)) == (0, f"ok {answer(new)}") and site.reloads == 2


def test_previous_version_that_cannot_be_kept(site):
    """The new files count."""
    site.run(full(leaf(days_left=50)))
    (site.dir / "full.pem.prev").mkdir()
    assert site.run(full(leaf(days_left=90)))[0] == 0
    assert site.names() == ["full.pem", "full.pem.prev", "key.pem", "key.pem.prev"]


def test_late_alarm_does_not_interrupt_the_renames():
    """A signal delivered after alarm(0): the handler must do nothing any more."""
    module = runpy.run_path(str(SCRIPT), run_name="receiver")
    module["deadline"]["on"] = True
    with pytest.raises(module["Failed"], match="did not finish"):
        module["out_of_time"](None, None)
    module["stop_deadline"]()
    module["out_of_time"](None, None)


def test_previous_files_belong_together(site):
    """A renewal may use the same key; a change of the modes alone keeps the previous version."""
    first, second, third = leaf(days_left=50, key="ec"), leaf(days_left=60), leaf(days_left=70)
    site.run(full(first, "ec"))
    for cert in (second, third):
        assert site.run(full(cert))[0] == 0
    prev = (site.dir / "full.pem.prev").read_text(), (site.dir / "key.pem.prev").read_text()
    assert prev == (pem(second) + chain_pem(), key_pem())
    site.settings(key_mode="640")
    assert site.run(full(third))[1].startswith("ok ")
    site.settings(key_mode="640", cert=site.dir / "cert.pem")                        # a new file in the settings
    assert site.run(full(third))[1].startswith("ok ")
    assert ((site.dir / "full.pem.prev").read_text(), (site.dir / "key.pem.prev").read_text()) == prev
    assert mode(site.dir / "key.pem") == 0o640 and not (site.dir / "cert.pem.prev").exists()


def test_lock_covers_every_folder(site, tmp_path):
    """Other settings may use the same key with another fullchain."""
    (tmp_path / "keys").mkdir()
    site.settings(key=tmp_path / "keys" / "k.pem")
    cmd = [PYTHON, "-I", str(short_script(tmp_path, "WORK_TIMEOUT")), "--config", str(site.conf)]
    for folder in (tmp_path / "keys", site.dir):
        fd = os.open(folder, os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        r = subprocess.run(cmd, input=full(leaf()).encode(), capture_output=True, timeout=20)
        os.close(fd)
        assert sshpush.interpret(r.returncode, r.stdout).kind == "retry" and site.names() == []


def test_odd_reload_marker(site):
    """A FIFO there would block opening it, with the lock held and no deadline."""
    site.settings(reload=site.reload)
    os.mkfifo(site.dir / ".full.pem.pk-reload")
    assert site.run(full(leaf()))[0] == 0 and site.names() == ["full.pem", "key.pem"]


def test_left_over_temporary_files_are_replaced(site, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (site.dir / ".key.pem.pk-new").symlink_to(victim)
    (site.dir / ".full.pem.pk-new").write_text("old")
    assert site.run(full(leaf()))[0] == 0
    assert site.names() == ["full.pem", "key.pem"] and victim.read_text() == "keep"


def short_script(tmp_path, name):
    path = tmp_path / "receive"
    text = SCRIPT.read_text()
    assert f"\n{name} = 30 " in text
    path.write_text(text.replace(f"\n{name} = 30 ", f"\n{name} = 1 "))
    return path


def test_second_delivery_waits_and_gives_up(site, tmp_path):
    """The line ProxyKeep shows as "push again later"."""
    cmd = [PYTHON, "-I", str(short_script(tmp_path, "WORK_TIMEOUT")), "--config", str(site.conf)]
    fh = os.open(site.dir, os.O_RDONLY)                               # the folder is the lock
    try:
        fcntl.flock(fh, fcntl.LOCK_EX)
        r = subprocess.run(cmd, input=full(leaf()).encode(), capture_output=True, timeout=20)
        assert sshpush.interpret(r.returncode, r.stdout).kind == "retry" and site.names() == []
        p = subprocess.Popen(site.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        p.stdin.write(full(leaf()).encode())
        p.stdin.close()
        p.stdin = None
        time.sleep(1)
        assert p.poll() is None and site.names() == []
        fcntl.flock(fh, fcntl.LOCK_UN)
        assert p.communicate(timeout=20)[0].startswith(b"ok ") and p.returncode == 0
    finally:
        os.close(fh)


def test_input_that_does_not_end(site, tmp_path):
    cmd = [PYTHON, "-I", str(short_script(tmp_path, "INPUT_TIMEOUT")), "--config", str(site.conf)]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    p.stdin.write(full(leaf()).encode())
    p.stdin.flush()
    try:
        assert select.select([p.stdout], [], [], 20)[0], "no answer"
        assert sshpush.interpret(p.wait(20), p.stdout.read()).kind == "retry" and site.names() == []
    finally:
        p.kill()
        p.stdin.close()


def test_key_is_in_no_answer_and_no_other_file(site, tmp_path):
    body = "".join(key_pem().splitlines()[1:-1])
    site.settings(reload=site.reload)
    site.run(full(leaf()))
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.name != "key.pem":
            assert body[:40] not in path.read_text()
    for data in (pem(leaf()) + key_pem() * 2, key_pem().replace("PRIVATE", "SECRET"), key_pem()[:-40]):
        assert body[:12] not in site.run(data)[1]


# --- by hand -----------------------------------------------------------------------------------------

def test_init_and_check(site):
    site.conf.unlink()
    code, line = site.run("", "--init")
    assert code == 0 and mode(site.conf) == 0o600 and "--check" in line
    assert site.run("", "--init") == (2, f"error: {site.conf} is there already")
    text = site.conf.read_text()
    assert "fullchain = /etc/ssl/example/fullchain.pem" in text
    active = text.replace("/etc/ssl/example", str(site.dir)).replace("\n#", "\n")       # every example line is valid
    keep = [ln for ln in active.splitlines() if re.match(r"\[receive\]|[a-z_]+ = ", ln)]
    site.settings("\n".join(keep).replace("systemctl reload nginx", str(site.reload)) + "\n")
    code, line = site.run("", "--check")
    assert code == 0 and line.startswith("settings ok; no certificate installed yet; reload: ")
    assert len(keep) == 11


def test_check_names_the_installed_certificate(site):
    cert = leaf()
    site.run(full(cert))
    assert site.run("", "--check") == (
        0, f"settings ok; installed: valid until {cert.not_valid_after_utc:%Y-%m-%d}; reload: none")


@pytest.mark.parametrize("args", [["--nonsense"], ["--check", "--force"], ["x"]])
def test_usage(site, args):
    assert site.run("", *args) == (
        2, "error: usage: proxykeep-receive [--config FILE] [--init | --check | --force]")


# --- the whole way ------------------------------------------------------------------------------------

@pytest.mark.skipif(SSHD is None, reason="no OpenSSH sshd installed")
def test_push_through_a_real_sshd(sshd, site, tmp_path):  # noqa: F811
    """ProxyKeep's push, sshd, the receiver as forced command."""
    keys = tmp_path / "authorized_keys"
    receiver = " ".join(site.command())
    keys.write_text(re.sub(r'command="[^"]*"', f'command="{receiver}"', keys.read_text()))
    client = sshpush.ClientKey(sshd["forced"], "", "")
    old, new = leaf(days_left=50), leaf(days_left=90)

    def push(cert):
        o = sshpush.push(_target(sshd), client, sshpush.bundle(pem(cert), chain_pem(), Secret(key_pem())))
        return o.color, o.kind
    assert push(new) == ("green", "ok") and push(new) == ("green", "unchanged") and push(old) == ("red", "refused")
    assert (site.dir / "full.pem").read_text() == pem(new) + chain_pem()


def test_limits_are_the_ones_proxykeep_checks():
    assert MODULE["MAX_INPUT"] == sshpush.MAX_BUNDLE and MODULE["MAX_BLOCKS"] == sshpush.MAX_BLOCKS
    assert MODULE["KEY_LABELS"] == sshpush.PEM_KEY_LABELS
    biggest = rsa.generate_private_key(65537, sshpush.MAX_RSA)
    assert len(made_key(biggest)) <= MODULE["MAX_KEY_BLOCK"]


@pytest.mark.parametrize("kind", ["rsa", "ec"])
@pytest.mark.parametrize("label, eku, ku, ns, ok", PURPOSES, ids=[u[0] for u in PURPOSES])
def test_sender_and_receiver_agree_on_certificates_for_servers(label, eku, ku, ns, ok, kind):
    """What ProxyKeep lets through before an upload or a switch (certcheck.for_servers) is
    what the receiver's OpenSSL takes as a server certificate, and nothing else."""
    cert = used_leaf(eku, ku, ns=ns, names=("app.example.org",), key=kind)
    key = serialization.load_pem_private_key(key_pem(kind).encode(), None).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    der = [c.public_bytes(serialization.Encoding.DER) for c in (cert, ca()[1])]
    try:
        MODULE["check_pair"](der, ("PRIVATE KEY", key), ["app.example.org"])
        accepted = True
    except MODULE["Refused"] as exc:
        assert "not one for servers" in str(exc)
        accepted = False
    assert accepted is ok and certcheck.for_servers(cert) is ok



@pytest.mark.parametrize("at", ["inter", "root"])
@pytest.mark.parametrize("label, eku, ok", CA_USES, ids=[u[0] for u in CA_USES])
def test_sender_and_receiver_agree_on_the_cas_of_a_path(label, eku, ok, at):
    """OpenSSL applies the purpose to every certificate of the path, the anchor included.
    ProxyKeep's chain check says the same (certcheck.verify_chain, state "purpose"), and
    the receiver, which gets the path without its root, refuses the intermediate."""
    cert, inter, root = used_chain(eku, at, key="rsa")
    try:
        MODULE["handshake"](pem(cert) + pem(inter), key_pem("rsa"), pem(root))
        accepted = True
    except ssl.SSLCertVerificationError as exc:
        assert exc.verify_code == MODULE["WRONG_PURPOSE"]
        accepted = False
    state = certcheck.verify_chain(cert, [inter], certcheck.TrustStore((root,), 1, 0), datetime.now(UTC)).state
    assert accepted is ok and state == ("ok" if ok else "purpose")
    key = serialization.load_pem_private_key(key_pem("rsa").encode(), None).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    der = [c.public_bytes(serialization.Encoding.DER) for c in (cert, inter)]
    if ok or at == "root":
        MODULE["check_pair"](der, ("PRIVATE KEY", key), ["app.example.org"])
    else:
        with pytest.raises(MODULE["Refused"], match="not one for servers"):
            MODULE["check_pair"](der, ("PRIVATE KEY", key), ["app.example.org"])
