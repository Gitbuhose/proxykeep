# SPDX-License-Identifier: GPL-3.0-or-later
"""The ACME client, the account and the encrypted keys (stage 4). The stand-in checks
every signature; the same steps run against a real test CA in tests_live/test_acme_live.py."""

import base64
import hashlib
import io
import json
import logging
import os
import stat
import threading
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from proxykeep import certs, cli, config, providers, runs
from proxykeep.acme import account, client, jws, keystore, orders, worker
from proxykeep.acme.client import AcmeClient, AcmeError
from proxykeep.acme.keystore import KeyStore, KeyStoreError
from proxykeep.db.engine import make_engine
from proxykeep.db.migrate import migrate

from fakes.acme import BASE, DIRECTORY, KID, MAC, FakeAcme

NAMES = ("*.example.org", "example.org")
SECRET = "an ACME key secret of forty characters.."
HMAC = base64.urlsafe_b64encode(MAC).decode()


def settings(tmp_path, **env):
    base = {"DATA_DIR": str(tmp_path), "ACME_DIRECTORY": DIRECTORY, "ACME_KEY_SECRET": SECRET,
            "ACME_EAB_KID": KID, "ACME_EAB_HMAC": HMAC}
    return config.load({k: v for k, v in {**base, **env}.items() if v is not None})


def registered(tmp_path, **kw):
    fake = FakeAcme(**kw)
    s = settings(tmp_path)
    account.register(s, accept_terms=True, transport=fake.transport())
    keys = account.store(s)
    key = keys.account(DIRECTORY)
    c = account.open_client(s, key, keys.account_url(DIRECTORY, key), transport=fake.transport())
    fake.calls.clear()
    return fake, keys, c


def ready_order(fake, c, names=NAMES):
    order = c.new_order(names)
    auths = [c.authorisation(a) for a in order.authorisations]
    fake.txt |= {c.dns_value(a.dns) for a in auths}
    for a in auths:
        c.answer(a.dns)
    return c.order(order.url)


# --- signatures ---------------------------------------------------------------------------------

def test_thumbprint_of_a_known_key():
    """P-256 key of RFC 7515, appendix A.3, and its thumbprint as other implementations give it."""
    d = int.from_bytes(base64.urlsafe_b64decode("jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI="), "big")
    key = ec.derive_private_key(d, ec.SECP256R1())
    assert jws.jwk(key) == {"crv": "P-256", "kty": "EC", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}
    assert jws.thumbprint(key) == "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"


@pytest.mark.parametrize("text,key", [
    (HMAC, MAC), (HMAC.rstrip("="), MAC), (f" {HMAC}\n", MAC),
    (base64.b64encode(b"\xfb\xff" * 16).decode(), b"\xfb\xff" * 16), (jws.b64(b"\xfb\xff" * 16), b"\xfb\xff" * 16),
    ("", None), ("short", None), ("not base64 at all, really!", None), ("ä" * 40, None), ("A" * 41, None)])
def test_mac_key_as_the_ca_shows_it(text, key):
    assert jws.mac_key(text) == key


# --- settings -----------------------------------------------------------------------------------

@pytest.mark.parametrize("env", [
    {"ACME_DIRECTORY": "http://ca.example.org/directory"}, {"ACME_DIRECTORY": "https://"},
    {"ACME_DIRECTORY": "https://user:secret-word@ca.example.org/"}, {"ACME_DIRECTORY": "https://ca.example.org/ x"},
    {"ACME_DIRECTORY": "https://[ca.example.org/"}, {"ACME_KEY_SECRET": "x" * 31}, {"ACME_EAB_HMAC": None},
    {"ACME_EAB_KID": None}, {"ACME_EAB_KID": "two words"}, {"ACME_EAB_HMAC": "secret-word!"},
    {"ACME_EMAIL": "nobody"}, {"ACME_DIRECTORY": "https://ca.example.org/\x01dir"}, {"ACME_KEY_SECRET": " " * 40},
    {"ACME_KEY_SECRET": "x" * 40 + "\udcff"}, {"APP_SECRET": SECRET}])
def test_settings_refused(tmp_path, env):
    with pytest.raises(config.ConfigError) as exc:
        settings(tmp_path, **env)
    assert "secret-word" not in str(exc.value) and SECRET not in str(exc.value)


def test_settings_show_no_secret_and_need_the_key_secret(tmp_path):
    s = settings(tmp_path)
    assert s.acme_configured and SECRET not in repr(s) and HMAC not in repr(s) and KID not in repr(s)
    assert not settings(tmp_path, ACME_KEY_SECRET=None).acme_configured
    assert not settings(tmp_path, ACME_DIRECTORY=None).acme_configured


def test_binary_secret_file_is_a_clear_error(tmp_path):
    (tmp_path / "secret").write_bytes(b"\xff" * 40)
    with pytest.raises(config.ConfigError, match="not text"):
        settings(tmp_path, ACME_KEY_SECRET=None, ACME_KEY_SECRET_FILE=str(tmp_path / "secret"))


def test_key_secret_under_the_data_folder_is_refused(tmp_path):
    """Also behind a link: a copy of the folder would hold the keys and what opens them."""
    data, outside = tmp_path / "data", tmp_path / "data-secrets"
    data.mkdir()
    outside.mkdir()
    (outside / "good").write_text("s" * 40)
    (data / "secret").write_text("s" * 40)
    (outside / "link").symlink_to(data / "secret")
    env = {"DATA_DIR": str(data), "ACME_KEY_SECRET": None}
    assert settings(tmp_path, **env, ACME_KEY_SECRET_FILE=str(outside / "good")).acme_configured
    for path in (data / "secret", outside / "link"):
        with pytest.raises(config.ConfigError, match="must not lie under DATA_DIR"):
            settings(tmp_path, **env, ACME_KEY_SECRET_FILE=str(path))


# --- keys on the disk -----------------------------------------------------------------------------

def test_keys_are_encrypted_private_and_never_overwritten(tmp_path):
    keys = KeyStore(str(tmp_path), SECRET)
    acc, order = keys.create_account(DIRECTORY), keys.create_order("7")
    folder = tmp_path / "acme"
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    files = sorted(folder.iterdir())
    assert len(files) == 2                                     # nothing temporary left
    for f in files:
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
        assert f.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
        for password in (None, SECRET.encode()):
            with pytest.raises((TypeError, ValueError)):
                serialization.load_pem_private_key(f.read_bytes(), password)
    assert keys.account(DIRECTORY).private_numbers() == acc.private_numbers()
    assert keys.order("7").private_numbers() == order.private_numbers()
    for again in (lambda: keys.create_account(DIRECTORY), lambda: keys.create_order("7")):
        with pytest.raises(KeyStoreError) as exc:
            again()
        assert exc.value.code == keystore.EXISTS
    assert keys.order("7").private_numbers() == order.private_numbers()
    assert len(list(folder.iterdir())) == 2


def test_key_needs_its_secret_and_its_name(tmp_path):
    keys = KeyStore(str(tmp_path), SECRET)
    keys.create_order("1")
    with pytest.raises(KeyStoreError) as exc:
        KeyStore(str(tmp_path), SECRET + "x").order("1")
    assert exc.value.code == keystore.LOCKED and exc.value.__suppress_context__
    (tmp_path / "acme" / "order-1.pem").rename(tmp_path / "acme" / "order-2.pem")
    with pytest.raises(KeyStoreError) as exc:
        keys.order("2")                                        # a file in the place of another
    assert exc.value.code == keystore.LOCKED
    with pytest.raises(KeyStoreError) as exc:
        keys.order("1")
    assert exc.value.code == keystore.MISSING


def test_unencrypted_or_huge_file_is_not_a_key(tmp_path):
    keys = KeyStore(str(tmp_path), SECRET)
    key = keys.create_order("1")
    path = tmp_path / "acme" / "order-1.pem"
    path.write_bytes(keystore.key_pem(key).reveal().encode())
    with pytest.raises(KeyStoreError) as exc:
        keys.order("1")
    assert exc.value.code == keystore.UNREADABLE
    path.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----" + b"A" * keystore.MAX_FILE)
    with pytest.raises(KeyStoreError) as exc:
        keys.order("1")
    assert exc.value.code == keystore.UNREADABLE


@pytest.mark.parametrize("bad", ["../app_secret", "a/b", "", "A", "x" * 41, "1\n"])
def test_key_names_stay_in_the_folder(tmp_path, bad):
    keys = KeyStore(str(tmp_path), SECRET)
    for call in (keys.create_order, keys.order, keys.delete_order):
        with pytest.raises(ValueError):
            call(bad)
    assert not (tmp_path / "acme").exists() or not list((tmp_path / "acme").iterdir())


def test_delete_order_key(tmp_path):
    keys = KeyStore(str(tmp_path), SECRET)
    keys.delete_order("1")                                     # no folder yet
    keys.create_order("1")
    keys.delete_order("1")
    keys.delete_order("1")
    assert list((tmp_path / "acme").iterdir()) == []


def test_delete_takes_what_a_stop_while_writing_left(tmp_path, monkeypatch):
    """Killed between link() and unlink(): the copy opens like the key itself."""
    keys = KeyStore(str(tmp_path), SECRET)
    keys.create_order("7")
    keys.create_order("71")
    folder = tmp_path / "acme"
    (folder / ".order-7.pem.0123456789abcdef").write_bytes((folder / "order-7.pem").read_bytes())
    keys.delete_order("7")
    assert [f.name for f in folder.iterdir()] == ["order-71.pem"]


def test_folder_is_private_and_no_link(tmp_path):
    folder = tmp_path / "acme"
    folder.mkdir(mode=0o755)
    keys = KeyStore(str(tmp_path), SECRET)
    keys.create_order("1")
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    other = tmp_path / "other"
    folder.rename(other)
    folder.symlink_to(other)
    with pytest.raises(KeyStoreError) as exc:
        keys.create_order("2")
    assert exc.value.code == keystore.UNWRITABLE and [f.name for f in other.iterdir()] == ["order-1.pem"]
    with pytest.raises(KeyStoreError) as exc:
        keys.order("1")
    assert exc.value.code == keystore.UNREADABLE
    with pytest.raises(KeyStoreError) as exc:
        keys.delete_order("1")
    assert exc.value.code == keystore.UNWRITABLE and [f.name for f in other.iterdir()] == ["order-1.pem"]


def test_only_a_plain_file_is_read(tmp_path):
    keys = KeyStore(str(tmp_path), SECRET)
    keys.create_order("1")
    folder = tmp_path / "acme"
    os.mkfifo(folder / "order-2.pem")
    (folder / "order-3.pem").symlink_to(folder / "order-1.pem")
    (folder / "order-4.pem").mkdir()
    before = len(os.listdir("/proc/self/fd"))
    codes = []

    def read():
        for name in ("2", "3", "4", "4", "4"):
            try:
                keys.order(name)
            except KeyStoreError as exc:
                codes.append(exc.code)
    t = threading.Thread(target=read, daemon=True)             # would block on the pipe
    t.start()
    t.join(5)
    assert codes == [keystore.UNREADABLE] * 5
    assert len(os.listdir("/proc/self/fd")) == before          # none stays open


def test_key_of_another_type_is_refused(tmp_path):
    keys = KeyStore(str(tmp_path), SECRET)
    keys._create("order-1", ec.generate_private_key(ec.SECP256R1()))
    keys._create(keystore.account_name(DIRECTORY), ec.generate_private_key(ec.SECP384R1()))
    for call in (lambda: keys.order("1"), lambda: keys.account(DIRECTORY)):
        with pytest.raises(KeyStoreError) as exc:
            call()
        assert exc.value.code == keystore.UNREADABLE


def test_key_and_folder_are_synced(tmp_path, monkeypatch):
    kinds, real = [], os.fsync

    def fsync(fd):
        kinds.append("folder" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
        real(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    KeyStore(str(tmp_path), SECRET).create_account(DIRECTORY)
    assert kinds == ["folder", "file", "folder"]               # /data for the new folder, the key, its name


def test_failed_write_leaves_nothing(tmp_path, monkeypatch):
    keys = KeyStore(str(tmp_path), SECRET)

    def full(_fd):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(KeyStoreError) as exc:
        keys.create_order("1")
    assert exc.value.code == keystore.UNWRITABLE
    assert list((tmp_path / "acme").iterdir()) == []


def test_key_and_request_for_the_upload():
    key = keystore.rsa.generate_private_key(65537, 2048)
    assert "PRIVATE KEY" not in repr(keystore.key_pem(key))
    csr = x509.load_der_x509_csr(keystore.csr_der(key, NAMES))
    assert csr.is_signature_valid and csr.subject.rfc4514_string() == "CN=*.example.org"
    long = "a" * 60 + ".example.org"
    assert x509.load_der_x509_csr(keystore.csr_der(key, (long,))).subject.rfc4514_string() == ""
    assert x509.load_der_x509_csr(keystore.csr_der(key, (long, "example.org"))).subject.rfc4514_string() \
        == "CN=example.org"
    for bad in ((), ("EXAMPLE.org",), ("a b.example.org",), ("example.org", "example.org"), ("bücher.example.org",),
                ("a.*.example.org",), ("example.org\n",)):
        with pytest.raises(ValueError):
            keystore.csr_der(key, bad)


# --- account --------------------------------------------------------------------------------------

def test_register_once(tmp_path):
    fake = FakeAcme()
    s = settings(tmp_path, ACME_EMAIL="admin@example.org")
    with pytest.raises(account.TermsNotAccepted) as exc:
        account.register(s, accept_terms=False, transport=fake.transport())
    assert exc.value.terms == fake.terms and not (tmp_path / "acme").exists()
    first = account.register(s, accept_terms=True, transport=fake.transport())
    assert first.created and [a["contact"] for a in fake.accounts.values()] == [["mailto:admin@example.org"]]
    second = account.register(s, accept_terms=False, transport=fake.transport())
    assert (second.url, second.created) == (first.url, False) and len(fake.accounts) == 1


def test_register_again_after_a_stop_uses_the_same_key(tmp_path):
    """The CA made the account, its answer was lost: the next run finds it instead of
    using the binding up for a second one."""
    fake = FakeAcme()
    s = settings(tmp_path)

    def lose(method, path):
        if path == "/new-account" and not fake.accounts:
            fake.hook = None
            fake.handle(lost[0])
            raise httpx.ReadTimeout("lost")
    lost = []
    fake.hook = lose
    real = fake.handle
    transport = httpx.MockTransport(lambda r: (lost.append(r) if r.url.path == "/new-account" else None, real(r))[1])
    with pytest.raises(AcmeError) as exc:
        account.register(s, accept_terms=True, transport=transport)
    assert exc.value.kind == providers.TIMEOUT and len(fake.accounts) == 1
    again = account.register(s, accept_terms=False, transport=fake.transport())
    assert not again.created and len(fake.accounts) == 1
    assert account.store(s).account_url(DIRECTORY, account.store(s).account(DIRECTORY)) == again.url


def test_register_needs_the_binding(tmp_path):
    fake = FakeAcme()
    s = settings(tmp_path, ACME_EAB_KID=None, ACME_EAB_HMAC=None)
    with pytest.raises(account.BindingMissing):
        account.register(s, accept_terms=True, transport=fake.transport())
    assert not (tmp_path / "acme").exists() and not fake.accounts
    assert account.register(s, accept_terms=True, transport=FakeAcme(binding=False).transport()).created


def test_wrong_binding(tmp_path):
    s = settings(tmp_path, ACME_EAB_HMAC=jws.b64(b"another key of thirty-two bytes."))
    with pytest.raises(AcmeError) as exc:
        account.register(s, accept_terms=True, transport=FakeAcme().transport())
    assert (exc.value.type, exc.value.status) == ("unauthorized", 403)


def test_another_ca_gets_a_key_of_its_own(tmp_path):
    keys = KeyStore(str(tmp_path), SECRET)
    keys.create_account(DIRECTORY)
    with pytest.raises(KeyStoreError) as exc:
        keys.account("https://other.example.org/directory")
    assert exc.value.code == keystore.MISSING


@pytest.mark.parametrize("content", ["", "[]", "{}", '{"directory": "x", "url": "https://ca.example.org/account/0"}'])
def test_damaged_address_file_is_found_again_and_repaired(tmp_path, content):
    fake, keys, c = registered(tmp_path)
    path = next((tmp_path / "acme").glob("*.json"))
    path.write_text(content)
    assert keys.account_url(DIRECTORY, keys.account(DIRECTORY)) is None
    s = settings(tmp_path)
    assert [x.state for x in account.check(s, fake.transport())] == ["ok", "ok"]
    account.register(s, accept_terms=False, transport=fake.transport())
    assert keys.account_url(DIRECTORY, keys.account(DIRECTORY)) == f"{BASE}/account/0"


@pytest.mark.parametrize("url", ["http://other.example.net/x", "https://user:pw@ca.example.org/account/0", 5])
def test_saved_address_is_checked_like_one_from_the_ca(tmp_path, url):
    fake, keys, _c = registered(tmp_path)
    path = next((tmp_path / "acme").glob("*.json"))
    path.write_text(json.dumps({**json.loads(path.read_text()), "url": url}))
    assert keys.account_url(DIRECTORY, keys.account(DIRECTORY)) is None
    assert [c.state for c in account.check(settings(tmp_path), fake.transport())] == ["ok", "ok"]


def test_saved_address_of_another_key_is_not_used(tmp_path):
    """A new key beside the old address (a stop after the key was written): no account yet,
    not a refused signature."""
    fake, keys, _c = registered(tmp_path)
    next((tmp_path / "acme").glob("*.pem")).unlink()
    keys.create_account(DIRECTORY)
    s = settings(tmp_path)
    assert [c.detail for c in account.check(s, fake.transport())][1] == "detail.acme.no_account"
    assert account.register(s, accept_terms=True, transport=fake.transport()).url == f"{BASE}/account/1"
    assert keys.account_url(DIRECTORY, keys.account(DIRECTORY)) == f"{BASE}/account/1"


def test_terms_are_foreign_text(tmp_path):
    fake = FakeAcme()
    fake.terms = "https://ca.example.org/\x1b]0;x\x07terms"
    with pytest.raises(account.TermsNotAccepted) as exc:
        account.register(settings(tmp_path), accept_terms=False, transport=fake.transport())
    assert exc.value.terms == "https://ca.example.org/ ]0;x terms"


def test_known_account_may_be_answered_with_its_address_only(tmp_path):
    fake, _keys, c = registered(tmp_path)
    fake.hook = lambda m, p: httpx.Response(200, headers={"Location": f"{BASE}/account/0"}) \
        if p == "/new-account" else None
    assert c.find_account() == client.Account(f"{BASE}/account/0", "valid")


@pytest.mark.parametrize("answer", [httpx.Response(200), httpx.Response(204)])
def test_empty_answer_about_an_account_is_no_answer(tmp_path, answer):
    fake, _keys, c = registered(tmp_path)
    fake.hook = lambda m, p: answer if p.startswith("/account") else None
    with pytest.raises(AcmeError) as exc:
        c.read_account()
    assert exc.value.kind == providers.PROTOCOL


def test_ca_that_asks_for_the_binding_before_it_looks(tmp_path):
    """After a stop between key and registration: the look-up must not end in a dead end."""
    fake = FakeAcme()
    fake.binding_first = True
    s = settings(tmp_path)
    account.store(s).create_account(DIRECTORY)
    assert [c.detail for c in account.check(s, fake.transport())][1] == "detail.acme.no_account"
    with pytest.raises(account.TermsNotAccepted):
        account.register(s, accept_terms=False, transport=fake.transport())
    assert account.register(s, accept_terms=True, transport=fake.transport()).created
    assert not account.register(s, accept_terms=False, transport=fake.transport()).created


def test_look_up_that_creates_an_account_is_an_error(tmp_path):
    fake, _keys, c = registered(tmp_path)
    fake.hook = lambda m, p: fake.answer(201, {"status": "valid"}, Location=f"{BASE}/account/9") \
        if p == "/new-account" else None
    with pytest.raises(AcmeError) as exc:
        c.find_account()
    assert exc.value.kind == providers.PROTOCOL


def test_address_file_that_is_none_does_not_blame_the_key(tmp_path):
    fake, _keys, _c = registered(tmp_path)
    path = next((tmp_path / "acme").glob("*.json"))
    path.unlink()
    path.symlink_to(tmp_path / "nowhere")
    s = settings(tmp_path)
    assert [c.state for c in account.check(s, fake.transport())] == ["ok", "ok"]
    account.register(s, accept_terms=False, transport=fake.transport())
    assert path.is_file() and not path.is_symlink()


def test_check_lines(tmp_path):
    fake = FakeAcme()
    s = settings(tmp_path)

    def lines(s=s):
        return [(c.name, c.state, c.detail) for c in account.check(s, fake.transport())]
    ca = ("directory", "ok", "detail.acme.binding")
    assert lines() == [ca, ("account", "warn", "detail.acme.no_account")]
    account.register(s, accept_terms=True, transport=fake.transport())
    assert lines() == [ca, ("account", "ok", "detail.acme.account")]
    assert lines(settings(tmp_path, ACME_KEY_SECRET="y" * 40)) == [ca, ("account", "fail", "detail.acme.key_locked")]
    next(iter(fake.accounts.values()))["status"] = "deactivated"
    assert lines() == [ca, ("account", "fail", "detail.acme.account_state")]
    fake.hook = lambda m, p: httpx.Response(503)
    assert lines() == [("directory", "fail", "err.http")]


# --- orders ---------------------------------------------------------------------------------------

def test_order_from_names_to_chain(tmp_path):
    fake, keys, c = registered(tmp_path, processing_polls=2)
    order = c.new_order(NAMES)
    assert order.status == "pending" and order.certificate is None
    auths = [c.authorisation(a) for a in order.authorisations]
    assert [(a.name, a.wildcard, a.status) for a in auths] == [("example.org", True, "pending"),
                                                              ("example.org", False, "pending")]
    values = {c.dns_value(a.dns) for a in auths}
    assert len(values) == 2                                    # two values at one name
    fake.txt |= values
    for a in auths:
        c.answer(a.dns)
    order = c.order(order.url)
    key = keys.create_order("1")
    states = [order.status, c.finalize(order, keystore.csr_der(key, NAMES)).status]
    for _ in range(3):
        order = c.order(order.url)
        states.append(order.status)
    assert states == ["ready", "processing", "processing", "processing", "valid"] and order.retry_after == 7
    chain = certs.load_all(c.certificate(order))
    assert len(chain) == 2 and chain[0].public_key().public_numbers() == key.public_key().public_numbers()
    assert None in fake.payloads and {} in fake.payloads      # POST-as-GET is empty, an answer is {}


def test_finalize_only_when_ready_and_only_once(tmp_path):
    fake, keys, c = registered(tmp_path)
    csr = keystore.csr_der(keys.create_order("1"), NAMES)
    order = c.new_order(NAMES)
    fake.calls.clear()
    with pytest.raises(AcmeError) as exc:
        c.finalize(order, csr)
    assert exc.value.type == client.NOT_READY and fake.calls == []          # nothing was sent
    order = ready_order(fake, c)
    done = c.finalize(order, csr)
    with pytest.raises(AcmeError):
        c.finalize(done, csr)
    assert sum(x.startswith("POST /finalize") for x in fake.calls) == 1


def test_lost_answer_to_finalize_is_not_sent_again(tmp_path):
    fake, keys, c = registered(tmp_path)
    order = ready_order(fake, c)
    fake.calls.clear()

    def lost(method, path):
        if path.startswith("/finalize"):
            raise httpx.ReadTimeout("lost")
    fake.hook = lost
    with pytest.raises(AcmeError) as exc:
        c.finalize(order, keystore.csr_der(keys.create_order("1"), NAMES))
    assert exc.value.kind == providers.TIMEOUT
    assert sum(x.startswith("POST /finalize") for x in fake.calls) == 1


def test_second_order_while_the_first_is_processing(tmp_path):
    """Measured at a commercial CA: the second one stays `ready` and can be finalised later."""
    fake, keys, c = registered(tmp_path, processing_polls=0)
    first, second = ready_order(fake, c), ready_order(fake, c)
    csr = keystore.csr_der(keys.create_order("1"), NAMES)
    c.finalize(first, csr)
    with pytest.raises(AcmeError) as exc:
        c.finalize(second, csr)
    assert (exc.value.type, exc.value.status) == (client.SERVER_INTERNAL, 400)
    assert c.order(first.url).status == "valid"
    assert c.finalize(c.order(second.url), csr).status == "processing"


def test_wrong_record(tmp_path):
    fake, _keys, c = registered(tmp_path)
    order = c.new_order(("app.example.org",))
    auth = c.authorisation(order.authorisations[0])
    c.answer(auth.dns)
    assert c.order(order.url).status == "invalid"
    problem = c.authorisation(order.authorisations[0]).dns.problem
    assert problem == client.Problem("unauthorized", "Correct value not found")


def test_bad_nonce_is_tried_again_but_not_for_ever(tmp_path):
    fake, _keys, c = registered(tmp_path)
    fake.bad_nonces = client.NONCE_TRIES - 1
    assert c.new_order(NAMES).status == "pending" and len(fake.orders) == 1
    fake.bad_nonces = 1000
    with pytest.raises(AcmeError) as exc:
        c.new_order(NAMES)
    assert exc.value.type == client.BAD_NONCE and fake.bad_nonces == 1000 - client.NONCE_TRIES


def test_only_a_bad_nonce_is_sent_again(tmp_path):
    fake, _keys, c = registered(tmp_path)
    fake.hook = lambda m, p: httpx.Response(500, json={"type": "about:blank", "detail": "busy"}, headers={
        "Content-Type": "application/problem+json"}) if p == "/new-order" else None
    with pytest.raises(AcmeError) as exc:
        c.new_order(NAMES)
    assert (exc.value.type, exc.value.problem.detail) == ("", "busy")
    assert fake.calls.count("POST /new-order") == 1


def test_nonce_is_never_used_twice(tmp_path):
    """An answer without a nonce: a fresh one is fetched instead of the last one."""
    fake, _keys, c = registered(tmp_path)
    c.new_order(NAMES)
    fake.calls.clear()
    fake.hook = lambda m, p: httpx.Response(200, json=fake.show(fake.orders[0])) if p == "/order/0" else None
    for _ in range(2):
        c.order(f"{BASE}/order/0")
    assert fake.calls == ["POST /order/0", "HEAD /nonce", "POST /order/0"]


def test_a_step_ends_in_time(tmp_path, monkeypatch):
    """A CA that refuses every nonce, slowly: no new try after the budget."""
    fake, _keys, c = registered(tmp_path)
    clock = [0.0]
    monkeypatch.setattr(client.time, "monotonic", lambda: clock[0])

    def slow(method, path):
        clock[0] += 35
    fake.hook, fake.bad_nonces = slow, 1000
    monkeypatch.setattr(client, "exchange", lambda http, _s, m, u, **kw: (http.request(m, u, **kw), 0))
    with pytest.raises(AcmeError) as exc:
        c.new_order(NAMES)
    assert exc.value.kind == providers.TIMEOUT and clock[0] <= 105


def test_reused_authorisation_needs_no_challenge(tmp_path):
    """A CA may reuse a valid authorisation for days; what it says about its challenges then
    does not matter."""
    fake, _keys, c = registered(tmp_path)
    c.new_order(NAMES)
    base = {"status": "valid", "identifier": {"type": "dns", "value": "*.Example.org"}}
    for more in ({}, {"challenges": []}, {"challenges": [{"type": "dns-01", "status": "valid"}]}):
        fake.hook = lambda m, p, more=more: fake.answer(200, {**base, **more}) if p == "/authz/0/0" else None
        a = c.authorisation(f"{BASE}/authz/0/0")
        assert (a.name, a.wildcard, a.status, a.dns) == ("example.org", True, "valid", None)


# --- a CA that answers strangely --------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://ca.example.org/x", "https://", "ftp://ca.example.org/x", 5, None, "",
                                 "https://user:pw@ca.example.org/x", "https://ca.example.org/a b",
                                 "https://ca.example.org/\nx", "https://[ca/", "https://ca.example.org:99999/",
                                 "https://ca.example.org/" + "x" * 2000, "//ca.example.org/x"])
def test_addresses_only_over_https(url):
    with pytest.raises(AcmeError) as exc:
        client.checked_url(url)
    assert exc.value.kind == providers.PROTOCOL


@pytest.mark.parametrize("answer", [
    httpx.Response(200, text="<html>"), httpx.Response(200, json=[]), httpx.Response(200, json={}),
    httpx.Response(200, json={"newNonce": "http://ca.example.org/n", "newAccount": "https://ca.example.org/a",
                              "newOrder": "https://ca.example.org/o"})])
def test_strange_directory(answer):
    c = AcmeClient(DIRECTORY, None, transport=httpx.MockTransport(lambda r: answer))
    with pytest.raises(AcmeError) as exc:
        c.directory()
    assert exc.value.kind == providers.PROTOCOL


def test_redirect_is_not_followed():
    seen = []

    def handle(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://other.example.org/"})
    c = AcmeClient(DIRECTORY, None, transport=httpx.MockTransport(handle))
    with pytest.raises(AcmeError) as exc:
        c.directory()
    assert exc.value.kind == providers.REDIRECT and seen == [DIRECTORY]


@pytest.mark.parametrize("change", [{"status": "odd"}, {"status": None}, {"authorizations": []}, {"finalize": None},
                                    {"authorizations": ["http://ca.example.org/x"]}, {"authorizations": "x"},
                                    {"authorizations": ["https://ca.example.org/x"] * 101}, {"certificate": 7}])
def test_strange_order(tmp_path, change):
    fake, _keys, c = registered(tmp_path)
    c.new_order(NAMES)
    good = fake.show(fake.orders[0])
    fake.hook = lambda m, p: fake.answer(200, {**good, **change}) if p == "/order/0" else None
    with pytest.raises(AcmeError) as exc:
        c.order(f"{BASE}/order/0")
    assert exc.value.kind == providers.PROTOCOL


@pytest.mark.parametrize("token", ["short", "x" * 300, "with.dot" * 4, "line\n" * 5, "x" * 30 + "\n", None, "ä" * 30])
def test_strange_token(tmp_path, token):
    fake, _keys, c = registered(tmp_path)
    c.new_order(NAMES)
    data = fake.show_auth(fake.orders[0], 0)
    data["challenges"][1]["token"] = token
    fake.hook = lambda m, p: fake.answer(200, data) if p == "/authz/0/0" else None
    with pytest.raises(AcmeError) as exc:
        c.authorisation(f"{BASE}/authz/0/0")
    assert exc.value.kind == providers.PROTOCOL


@pytest.mark.parametrize("where,value", [("status", "odd"), ("status", None), ("challenge", "odd"),
                                         ("identifier", {"type": "ip", "value": "x"}),
                                         ("identifier", {"type": "dns", "value": "a" * 300_000}),
                                         ("identifier", {"type": "dns", "value": "example.org\n<b>"}),
                                         ("challenges", None)])
def test_strange_authorisation(tmp_path, where, value):
    fake, _keys, c = registered(tmp_path)
    c.new_order(NAMES)
    data = fake.show_auth(fake.orders[0], 0)
    if where == "challenge":
        data["challenges"][1]["status"] = value
    else:
        data[where] = value
    fake.hook = lambda m, p: fake.answer(200, data) if p == "/authz/0/0" else None
    with pytest.raises(AcmeError) as exc:
        c.authorisation(f"{BASE}/authz/0/0")
    assert exc.value.kind == providers.PROTOCOL


def test_strange_account_state(tmp_path):
    fake, _keys, c = registered(tmp_path)
    next(iter(fake.accounts.values()))["status"] = "odd"
    with pytest.raises(AcmeError) as exc:
        c.read_account()
    assert exc.value.kind == providers.PROTOCOL


def test_authorisation_without_dns(tmp_path):
    fake, _keys, c = registered(tmp_path)
    c.new_order(NAMES)
    data = fake.show_auth(fake.orders[0], 0)
    del data["challenges"][1]
    fake.hook = lambda m, p: fake.answer(200, data) if p == "/authz/0/0" else None
    assert c.authorisation(f"{BASE}/authz/0/0").dns is None


@pytest.mark.parametrize("body", [b"", b"no certificate", "ä".encode(), b"-----BEGIN PRIVATE KEY-----",
                                  b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n" * 11])
def test_strange_certificate(tmp_path, body):
    fake, _keys, c = registered(tmp_path)
    order = client.Order(f"{BASE}/order/0", "valid", (), f"{BASE}/f", f"{BASE}/cert/0", None, None)
    fake.hook = lambda m, p: httpx.Response(200, content=body) if p == "/cert/0" else None
    with pytest.raises(AcmeError) as exc:
        c.certificate(order)
    assert exc.value.kind == providers.PROTOCOL


def test_words_of_the_ca_are_cleaned_and_cut():
    p = client.parse_problem({"type": client.PROBLEM_PREFIX + "unauthorized",
                              "detail": "a\x1b[31m\nb\u202ec" + "x" * 900,
                              "subproblems": [{"detail": "never seen"}, 5]})
    assert p.type == "unauthorized" and p.detail.startswith("a [31m b c") and len(p.detail) == client.MAX_DETAIL
    p = client.parse_problem({"type": client.PROBLEM_PREFIX + "bad<b>", "detail": 5,
                              "subproblems": [{"detail": "one"}, {"detail": "two"}]})
    assert p == client.Problem("", "one; two")
    assert client.parse_problem("text") is None


def test_retry_after():
    now = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    got = [client.parse_retry_after(v, now) for v in (
        None, "", "30", "0", "99999999999999", "Tue, 29 Dec 2026 12:01:00 GMT", "Tue, 29 Dec 2020 12:01:00 GMT",
        "soon", "-5", "²")]
    assert got == [None, None, 30, 1, 3600, 60, 1, None, None, None]


def test_rate_limit(tmp_path):
    fake, _keys, c = registered(tmp_path)
    fake.hook = lambda m, p: httpx.Response(429, json={"type": client.PROBLEM_PREFIX + "rateLimited", "detail": "slow"},
                                            headers={"Content-Type": "application/problem+json", "Retry-After": "120"}
                                            ) if p == "/new-order" else None
    with pytest.raises(AcmeError) as exc:
        c.new_order(NAMES)
    assert (exc.value.kind, exc.value.retry_after) == (providers.RATE_LIMITED, 120)
    # some CAs say it with another status, or as plain JSON
    fake.hook = lambda m, p: httpx.Response(403, json={"type": client.PROBLEM_PREFIX + "rateLimited"}) \
        if p == "/new-order" else None
    with pytest.raises(AcmeError) as exc:
        c.new_order(NAMES)
    assert (exc.value.kind, exc.value.type) == (providers.RATE_LIMITED, "rateLimited")


# --- command line -----------------------------------------------------------------------------------

@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """proxykeep <command> with the stand-in as CA."""
    fake = FakeAcme()
    real = AcmeClient.__init__

    def init(self, *a, **kw):
        real(self, *a, **{**kw, "transport": fake.transport()})
    monkeypatch.setattr(AcmeClient, "__init__", init)
    monkeypatch.setattr(cli.logsetup, "setup", lambda: None)
    for name in list(os.environ):
        if name.startswith(("ACME_", "NPM_", "ADGUARD_", "SSH_", "DNS_")):
            monkeypatch.delenv(name)
    env = {"DATA_DIR": str(tmp_path), "ACME_DIRECTORY": DIRECTORY, "ACME_KEY_SECRET": SECRET, "ACME_EAB_KID": KID,
           "ACME_EAB_HMAC": HMAC, "DNS_PROVIDER": "none"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)

    def call(*args):
        umask = os.umask(0o022)
        try:
            code = cli.main(list(args))
        finally:
            os.umask(umask)
        out = capsys.readouterr()
        return code, out.out, out.err
    call.fake = fake
    return call


def test_command_register(run, caplog):
    caplog.set_level(logging.DEBUG)
    code, out, err = run("acme-register")
    assert code == 1 and run.fake.terms in err and "--accept-terms" in err
    code, out, err = run("acme-register", "--accept-terms")
    assert (code, err) == (0, "") and "account created, status valid" in out and "no longer needed" in out
    code, out, err = run("acme-register")
    assert code == 0 and "exists already" in out
    code, out, err = run("check")
    assert code == 0 and "OK       acme account      Account valid" in out
    assert "WARN     acme dns          Not set (ACME_DNS_PROVIDER)" in out
    assert not any(x in caplog.text for x in (SECRET, HMAC, "PRIVATE KEY"))


def test_command_register_says_why_not(run, monkeypatch):
    run.fake.extra_problem = {"detail": "No such customer"}
    monkeypatch.setenv("ACME_EAB_KID", "kid-2")
    code, _out, err = run("acme-register", "--accept-terms")
    assert code == 1 and "the CA refused (unauthorized): No such customer" in err
    monkeypatch.delenv("ACME_EAB_KID")
    monkeypatch.delenv("ACME_EAB_HMAC")
    code, _out, err = run("acme-register", "--accept-terms")
    assert code == 1 and "ACME_EAB_KID" in err
    monkeypatch.setenv("ACME_KEY_SECRET", "z" * 40)
    code, _out, err = run("acme-register", "--accept-terms")
    assert code == 1 and "does not open" in err


def test_commands_without_acme(run, monkeypatch):
    monkeypatch.delenv("ACME_KEY_SECRET")
    code, _out, err = run("acme-register", "--accept-terms")
    assert code == 2 and "ACME_KEY_SECRET" in err
    code, out, _err = run("check")
    assert code == 0 and "acme: off (ACME_KEY_SECRET is not set)" in out
    monkeypatch.delenv("ACME_DIRECTORY")
    assert "acme: not configured" in run("check")[1]
    assert run.fake.calls == []


def test_address_file_holds_no_secret(tmp_path):
    _fake, _keys, _c = registered(tmp_path)
    data = json.loads(next(Path(tmp_path, "acme").glob("*.json")).read_text())
    assert data == {"directory": DIRECTORY, "key": jws.thumbprint(_keys.account(DIRECTORY)), "url": f"{BASE}/account/0"}


# --- an account made by another client ------------------------------------------------------------

@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(65537, 2048)


def jwk_text(key, **change) -> bytes:
    """As certbot writes `private_key.json`."""
    n = key.private_numbers()
    if isinstance(n, rsa.RSAPrivateNumbers):
        pub = n.public_numbers
        data = {"kty": "RSA", "n": pub.n, "e": pub.e, "d": n.d, "p": n.p, "q": n.q, "dp": n.dmp1, "dq": n.dmq1,
                "qi": n.iqmp}
    else:
        data = {"kty": "EC", "crv": "P-256", "x": n.public_numbers.x, "y": n.public_numbers.y, "d": n.private_value}
    data = {k: jws.b64(v.to_bytes((v.bit_length() + 7) // 8, "big")) if isinstance(v, int) else v
            for k, v in data.items()}
    return json.dumps({k: v for k, v in {**data, **change}.items() if v is not None}).encode()


def pem(key, password=None) -> bytes:
    lock = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, lock)


def elsewhere(fake, key) -> str:
    """Another client registers `key`; returns the account's address."""
    c = AcmeClient(DIRECTORY, key, transport=fake.transport())
    return c.register(email=None, eab=(KID, MAC)).url


def under_way():
    raise account.OrderRunning


def test_thumbprint_of_an_rsa_key(rsa_key):
    """RFC 7638: SHA-256 over e, kty and n in this order, the numbers without a zero in front."""
    text = json.loads(jwk_text(rsa_key))
    plain = f'{{"e":"AQAB","kty":"RSA","n":"{text["n"]}"}}'
    assert jws.thumbprint(rsa_key) == jws.b64(hashlib.sha256(plain.encode()).digest())
    assert len(base64.urlsafe_b64decode(text["n"] + "==")) == 256


@pytest.mark.parametrize("form", ["jwk", "jwk without crt", "pem", "blanks"])
def test_key_of_another_client_is_read(rsa_key, form):
    text = {"jwk": jwk_text(rsa_key), "jwk without crt": jwk_text(rsa_key, dp=None, dq=None, qi=None),
            "pem": pem(rsa_key), "blanks": b"\n " + jwk_text(rsa_key) + b"\r\n"}[form]
    assert jws.read_key(text).private_numbers() == rsa_key.private_numbers()


def test_ec_key_of_another_client_is_read():
    key = ec.generate_private_key(ec.SECP256R1())
    assert jws.thumbprint(jws.read_key(jwk_text(key))) == jws.thumbprint(jws.read_key(pem(key))) == jws.thumbprint(key)


def test_text_that_is_no_account_key(rsa_key, caplog):
    other = rsa.generate_private_key(65537, 2048).private_numbers()
    short = rsa.generate_private_key(65537, 1024)
    curve = ec.generate_private_key(ec.SECP384R1())
    cases = [
        (b"", "no_key"), (b"{", "no_key"), (b"{}", "kind"), (b"[1]", "no_key"), (b"\xff\xfe", "no_key"),
        (b"{" + b" " * 20000 + b"}", "no_key"), (b'{"a":' * 3000, "no_key"),
        (jwk_text(rsa_key, d=None, p=None, q=None), "no_key"),                # the public half only
        (jwk_text(rsa_key, d=17), "no_key"), (jwk_text(rsa_key, d="***"), "no_key"),
        (jwk_text(rsa_key, p=""), "no_key"), (jwk_text(rsa_key, p="AA"), "no_key"),
        (jwk_text(rsa_key, p="AQ"), "no_key"),
        (jwk_text(rsa_key, p=jws.b64(other.p.to_bytes(128, "big"))), "no_key"),
        (jwk_text(rsa_key, kty="oct"), "kind"), (jwk_text(short), "kind"), (pem(short), "kind"), (pem(curve), "kind"),
        (pem(rsa_key, b"geheim"), "encrypted"),
        (pem(ed25519.Ed25519PrivateKey.generate()), "kind"),
        (rsa_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
         "no_key"),
    ]
    for text, code in cases:
        with pytest.raises(jws.KeyTextError) as exc:
            jws.read_key(text)
        assert exc.value.code == code, text[:60]
        assert str(exc.value) == code and exc.value.__cause__ is None and exc.value.__suppress_context__ is (
            exc.value.__context__ is not None)


def test_an_ec_key_that_does_not_belong_together_is_none():
    a, b = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    d = jws.b64(b.private_numbers().private_value.to_bytes(32, "big"))
    with pytest.raises(jws.KeyTextError):
        jws.read_key(jwk_text(a, d=d))


def test_order_with_an_rsa_account(tmp_path, rsa_key):
    fake = FakeAcme()
    url = elsewhere(fake, rsa_key)
    s = settings(tmp_path)
    got = account.adopt(s, rsa_key, replace=False, standstill=nullcontext, transport=fake.transport())
    assert got == account.Adopted("valid", None)
    keys = account.store(s)
    key = keys.account(DIRECTORY)
    assert keys.account_url(DIRECTORY, key) == url and jws.thumbprint(key) == jws.thumbprint(rsa_key)
    assert b"ENCRYPTED" in next(Path(tmp_path, "acme").glob("*.pem")).read_bytes()
    c = account.open_client(s, key, url, transport=fake.transport())
    assert ready_order(fake, c).status == client.READY
    assert [x.state for x in account.check(s, transport=fake.transport())] == ["ok", "ok"]


def test_adopt_keeps_the_old_key(tmp_path, rsa_key):
    fake, keys, _c = registered(tmp_path)
    old, s = keys.account(DIRECTORY), settings(tmp_path)
    file = next(Path(tmp_path, "acme").glob("*.pem"))
    before = file.read_bytes()
    url = elsewhere(fake, rsa_key)
    with pytest.raises(account.OtherKey):
        account.adopt(s, rsa_key, replace=False, standstill=nullcontext, transport=fake.transport())
    with pytest.raises(account.OrderRunning):
        account.adopt(s, rsa_key, replace=True, standstill=under_way, transport=fake.transport())
    assert file.read_bytes() == before and len(list(file.parent.iterdir())) == 2
    got = account.adopt(s, rsa_key, replace=True, standstill=nullcontext, transport=fake.transport())
    kept = file.with_name(got.kept)
    assert kept.read_bytes() == before and stat.S_IMODE(kept.stat().st_mode) == 0o600
    key = keys.account(DIRECTORY)
    assert jws.thumbprint(key) == jws.thumbprint(rsa_key) and keys.account_url(DIRECTORY, key) == url
    kept.replace(file)                                       # and back again
    assert jws.thumbprint(keys.account(DIRECTORY)) == jws.thumbprint(old)
    assert keys.account_url(DIRECTORY, old) is None          # the address of the other one is not used


def test_adopt_only_what_the_ca_calls_valid(tmp_path, rsa_key):
    fake, keys, _c = registered(tmp_path)
    s, folder = settings(tmp_path), Path(tmp_path, "acme")
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    with pytest.raises(account.NoSuchAccount):
        account.adopt(s, rsa_key, replace=True, standstill=nullcontext, transport=fake.transport())
    elsewhere(fake, rsa_key)
    fake.accounts[jws.thumbprint(rsa_key)]["status"] = "deactivated"
    got = account.adopt(s, rsa_key, replace=True, standstill=nullcontext, transport=fake.transport())
    assert got == account.Adopted("deactivated", None)
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before


def test_adopt_the_key_that_is_there(tmp_path):
    """Also while an order runs: nothing changes."""
    fake, keys, _c = registered(tmp_path)
    key = keys.account(DIRECTORY)
    got = account.adopt(settings(tmp_path), key, replace=False, standstill=under_way, transport=fake.transport())
    assert got == account.Adopted("valid", None) and len(list(Path(tmp_path, "acme").iterdir())) == 2


def test_adopt_over_a_key_that_does_not_open(tmp_path, rsa_key):
    fake, _keys, _c = registered(tmp_path)
    elsewhere(fake, rsa_key)
    s = settings(tmp_path, ACME_KEY_SECRET="z" * 40)
    with pytest.raises(account.OtherKey):
        account.adopt(s, rsa_key, replace=False, standstill=nullcontext, transport=fake.transport())
    assert account.adopt(s, rsa_key, replace=True, standstill=nullcontext, transport=fake.transport()).kept


def test_replaced_key_that_cannot_be_kept_stays(tmp_path, rsa_key, monkeypatch):
    fake, keys, _c = registered(tmp_path)
    old = jws.thumbprint(keys.account(DIRECTORY))
    elsewhere(fake, rsa_key)

    def no(*_a, **_kw):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(keystore.os, "link", no)
    with pytest.raises(KeyStoreError) as exc:
        account.adopt(settings(tmp_path), rsa_key, replace=True, standstill=nullcontext, transport=fake.transport())
    assert exc.value.code == keystore.UNWRITABLE and jws.thumbprint(keys.account(DIRECTORY)) == old


def test_a_failed_replacement_leaves_no_copies(tmp_path, rsa_key, monkeypatch):
    fake, keys, _c = registered(tmp_path)
    old, folder = jws.thumbprint(keys.account(DIRECTORY)), Path(tmp_path, "acme")
    before = sorted(p.name for p in folder.iterdir())

    def no(*_a, **_kw):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(keystore.os, "replace", no)
        with pytest.raises(KeyStoreError):
            keys.replace_account(DIRECTORY, rsa_key)
    assert sorted(p.name for p in folder.iterdir()) == before and jws.thumbprint(keys.account(DIRECTORY)) == old
    # replaced, but the folder could not be synced: then the copy is the only one of the old key
    calls = []

    def second(path):
        calls.append(path)
        no()
    monkeypatch.setattr(KeyStore, "_sync", staticmethod(second))
    kept = folder / keys.replace_account(DIRECTORY, rsa_key)
    assert len(calls) == 1 and jws.thumbprint(keys.account(DIRECTORY)) == jws.thumbprint(rsa_key)
    kept.replace(next(folder.glob("*.pem")))
    assert jws.thumbprint(keys.account(DIRECTORY)) == old


def test_replace_refuses_a_linked_folder(tmp_path, rsa_key):
    _fake, keys, _c = registered(tmp_path)
    away = tmp_path / "away"
    Path(tmp_path, "acme").rename(away)
    Path(tmp_path, "acme").symlink_to(away)
    with pytest.raises(KeyStoreError):
        keys.replace_account(DIRECTORY, rsa_key)
    assert len(list(away.iterdir())) == 2


def test_a_link_in_place_of_the_key_is_kept_as_a_link(tmp_path, rsa_key):
    _fake, keys, _c = registered(tmp_path)
    file = next(Path(tmp_path, "acme").glob("*.pem"))
    file.rename(tmp_path / "elsewhere")
    file.symlink_to(tmp_path / "elsewhere")
    assert file.with_name(keys.replace_account(DIRECTORY, rsa_key)).is_symlink() and not file.is_symlink()
    assert keys.account(DIRECTORY).private_numbers() == rsa_key.private_numbers()


def test_key_in_place_counts_even_if_the_address_is_not_saved(tmp_path, rsa_key, monkeypatch):
    fake, keys, _c = registered(tmp_path)
    url = elsewhere(fake, rsa_key)

    def no(*_a):
        raise KeyStoreError(keystore.UNWRITABLE, "account")
    with monkeypatch.context() as m:
        m.setattr(KeyStore, "save_account_url", no)
        got = account.adopt(settings(tmp_path), rsa_key, replace=True, standstill=nullcontext,
                            transport=fake.transport())
    assert got.status == "valid" and got.kept and keys.account_url(DIRECTORY, rsa_key) is None
    assert account.register(settings(tmp_path), accept_terms=False, transport=fake.transport()).url == url


def test_orders_stand_still_while_the_key_changes(tmp_path, rsa_key):
    """The CA is asked before, so the lock is held only for a moment; the key changes inside."""
    fake, keys, _c = registered(tmp_path)
    elsewhere(fake, rsa_key)
    fake.calls.clear()
    seen = []

    @contextmanager
    def watch():
        seen.append((len(fake.calls), jws.thumbprint(keys.account(DIRECTORY)) == jws.thumbprint(rsa_key)))
        yield
        seen.append((len(fake.calls), jws.thumbprint(keys.account(DIRECTORY)) == jws.thumbprint(rsa_key)))
    account.adopt(settings(tmp_path), rsa_key, replace=True, standstill=watch, transport=fake.transport())
    assert "POST /new-account" in fake.calls and seen == [(len(fake.calls), False), (len(fake.calls), True)]


def test_a_key_that_came_meanwhile_is_not_replaced(tmp_path, rsa_key):
    """`acme-register` or a second import finishes while the CA is asked."""
    fake = FakeAcme()
    elsewhere(fake, rsa_key)
    s = settings(tmp_path)
    keys = account.store(s)

    @contextmanager
    def other_first():
        keys.create_account(DIRECTORY)
        yield
    with pytest.raises(account.OtherKey):
        account.adopt(s, rsa_key, replace=False, standstill=other_first, transport=fake.transport())
    assert isinstance(keys.account(DIRECTORY), ec.EllipticCurvePrivateKey)


def test_ca_that_asks_for_the_binding_first_is_not_misread(tmp_path, rsa_key):
    fake = FakeAcme()
    fake.binding_first = True
    with pytest.raises(AcmeError) as exc:
        account.adopt(settings(tmp_path), rsa_key, replace=False, standstill=nullcontext, transport=fake.transport())
    assert exc.value.type == client.NEEDS_BINDING


def test_standstill(tmp_path, monkeypatch):
    engine = make_engine(f"sqlite:///{tmp_path / 'x.sqlite'}", None)
    migrate(engine)

    def place():
        return orders.start(engine, names=("example.org",), directory=DIRECTORY, store="0" * 32, actor="admin")

    def finish(order_id):
        with engine.connect() as conn:
            o = orders.get(conn, order_id)
        orders.end(engine, o, o.started_at, orders.STOPPED)
    first = place()
    holder = runs.acquire(engine, name=worker.LOCK)          # the job works on this order: say so
    with pytest.raises(account.OrderRunning), worker.standstill(engine):
        pass
    finish(first)
    with pytest.raises(account.JobBusy), worker.standstill(engine):
        pass
    runs.release(engine, holder, name=worker.LOCK)
    real, placed = runs.acquire, []

    def late(*a, **kw):
        placed.append(place())                               # a click just before the lock
        return real(*a, **kw)
    with monkeypatch.context() as m:
        m.setattr(worker.runs, "acquire", late)
        with pytest.raises(account.OrderRunning), worker.standstill(engine):
            pass
    finish(placed[0])
    with pytest.raises(ZeroDivisionError), worker.standstill(engine):
        assert runs.acquire(engine, name=worker.LOCK) is None
        raise ZeroDivisionError
    with worker.standstill(engine):                          # given back each time
        pass


class Stdin(io.TextIOWrapper):
    def __init__(self, data: bytes, tty=False):
        super().__init__(io.BytesIO(data))
        self.tty = tty

    def isatty(self):
        return self.tty


def test_command_import_account(run, monkeypatch, tmp_path, rsa_key, caplog):
    caplog.set_level(logging.DEBUG)
    text = jwk_text(rsa_key)

    def give(data, *args):
        monkeypatch.setattr("sys.stdin", Stdin(data))
        return run("acme-import-account", *args)
    code, _out, err = give(b"nothing")
    assert code == 1 and "no private key" in err and run.fake.calls == []
    code, _out, err = give(text)
    assert code == 1 and "knows no account for this key" in err and not list(tmp_path.glob("acme/*.pem"))
    elsewhere(run.fake, rsa_key)
    code, out, err = give(text)
    assert (code, err) == (0, "") and "in use, status valid" in out and "kept" not in out
    code, out, err = run("check")
    assert code == 0 and "OK       acme account      Account valid" in out
    other = ec.generate_private_key(ec.SECP256R1())
    elsewhere(run.fake, other)
    code, _out, err = give(pem(other))
    assert code == 1 and "--replace" in err
    engine = make_engine(f"sqlite:///{next(tmp_path.glob('*.sqlite'))}", None)
    running = orders.start(engine, names=("example.org",), directory=DIRECTORY, store="0" * 32, actor="admin")
    code, _out, err = give(pem(other), "--replace")
    assert code == 1 and "an order is running" in err
    with engine.connect() as conn:
        o = orders.get(conn, running)
    orders.end(engine, o, o.started_at, orders.STOPPED)
    holder = runs.acquire(engine, name=worker.LOCK)          # the background job is at work
    code, _out, err = give(pem(other), "--replace")
    assert code == 1 and "background job is at work" in err
    runs.release(engine, holder, name=worker.LOCK)
    code, out, err = give(pem(other), "--replace")
    assert (code, err) == (0, "") and "old key is kept" in out
    assert runs.acquire(engine, name=worker.LOCK)            # given back
    run.fake.accounts[jws.thumbprint(rsa_key)]["status"] = "deactivated"
    code, _out, err = give(text, "--replace")
    assert code == 1 and "deactivated" in err
    secret = json.loads(text)["d"]
    assert "PRIVATE KEY" not in caplog.text and secret not in caplog.text + out + err


def test_command_import_account_from_a_terminal(run, monkeypatch, rsa_key):
    elsewhere(run.fake, rsa_key)
    monkeypatch.setattr("sys.stdin", Stdin(b"", tty=True))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: jwk_text(rsa_key).decode())
    assert run("acme-import-account")[0] == 0
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "-----BEGIN PRIVATE KEY-----")
    code, _out, err = run("acme-import-account")
    assert code == 1 and "-T" in err


def test_register_hints_at_a_binding_used_before(run, monkeypatch):
    monkeypatch.setenv("ACME_EAB_KID", "kid-2")
    assert "one registration only" in run("acme-register", "--accept-terms")[2]
    run.fake.hook = lambda method, _path: httpx.Response(500) if method == "POST" else None
    assert "one registration only" not in run("acme-register", "--accept-terms")[2]
    no = {"type": "urn:ietf:params:acme:error:unauthorized", "detail": "go away"}
    run.fake.hook = lambda method, path: httpx.Response(403, json=no) if path == "/new-account" else None
    run.fake.binding = False
    monkeypatch.delenv("ACME_EAB_KID")
    monkeypatch.delenv("ACME_EAB_HMAC")
    err = run("acme-register", "--accept-terms")[2]
    assert "go away" in err and "one registration only" not in err
