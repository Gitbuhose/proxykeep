# SPDX-License-Identifier: GPL-3.0-or-later
"""The ACME client, the account and the encrypted keys (stage 4). The stand-in checks
every signature; the same steps run against a real test CA in tests_live/test_acme_live.py."""

import base64
import json
import logging
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from proxykeep import certs, cli, config, providers
from proxykeep.acme import account, client, jws, keystore
from proxykeep.acme.client import AcmeClient, AcmeError
from proxykeep.acme.keystore import KeyStore, KeyStoreError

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
    c = account.open_client(s, keys.account(DIRECTORY), keys.account_url(DIRECTORY), transport=fake.transport())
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
    {"ACME_EMAIL": "nobody"}, {"APP_SECRET": SECRET}])
def test_settings_refused(tmp_path, env):
    with pytest.raises(config.ConfigError) as exc:
        settings(tmp_path, **env)
    assert "secret-word" not in str(exc.value) and SECRET not in str(exc.value)


def test_settings_show_no_secret_and_need_the_key_secret(tmp_path):
    s = settings(tmp_path)
    assert s.acme_configured and SECRET not in repr(s) and HMAC not in repr(s) and KID not in repr(s)
    assert not settings(tmp_path, ACME_KEY_SECRET=None).acme_configured
    assert not settings(tmp_path, ACME_DIRECTORY=None).acme_configured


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
    keys.create_order("1")
    keys.delete_order("1")
    keys.delete_order("1")
    assert list((tmp_path / "acme").iterdir()) == []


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
    with pytest.raises(ValueError):
        keystore.csr_der(key, ())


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
    assert account.store(s).account_url(DIRECTORY) == again.url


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
    assert keys.account_url(DIRECTORY) is None
    s = settings(tmp_path)
    assert [x.state for x in account.check(s, fake.transport())] == ["ok", "ok"]
    account.register(s, accept_terms=False, transport=fake.transport())
    assert keys.account_url(DIRECTORY) == f"{BASE}/account/0"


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


# --- a CA that answers strangely --------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://ca.example.org/x", "https://", "ftp://ca.example.org/x", 5, None, "",
                                 "https://user:pw@ca.example.org/x", "https://ca.example.org/a b",
                                 "https://ca.example.org/\nx", "https://[ca/", "https://ca.example.org:99999/",
                                 "https://ca.example.org/" + "x" * 2000, "//ca.example.org/x"])
def test_addresses_only_over_https(url):
    with pytest.raises(AcmeError) as exc:
        client._url(url)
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


def test_authorisation_without_dns(tmp_path):
    fake, _keys, c = registered(tmp_path)
    c.new_order(NAMES)
    data = fake.show_auth(fake.orders[0], 0)
    del data["challenges"][1]
    fake.hook = lambda m, p: fake.answer(200, data) if p == "/authz/0/0" else None
    assert c.authorisation(f"{BASE}/authz/0/0").dns is None


@pytest.mark.parametrize("body", [b"", b"no certificate", "ä".encode(), b"-----BEGIN PRIVATE KEY-----"])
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
    assert data == {"directory": DIRECTORY, "url": f"{BASE}/account/0"}
