# SPDX-License-Identifier: GPL-3.0-or-later
"""The ACME client against Pebble, the test CA of Let's Encrypt (CI job `npm-live`). It
wants an external account binding here, refuses good nonces on purpose now and then, and
looks the TXT records up in a DNS server of its own (`pebble-challtestsrv`). The stand-in in
tests/fakes/acme.py follows what is measured here. PROXYKEEP_LIVE_PEBBLE is the folder with the
two programs; without it the file is skipped."""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess  # Pebble's two programs, fetched and checked by the job
import sys
import time
from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from proxykeep import certcheck, certs, config
from proxykeep.acme import account, keystore, orders
from proxykeep.acme.client import READY, VALID, AcmeClient, AcmeError, dns_name
from proxykeep.acme.jws import b64, mac_key, thumbprint
from proxykeep.acme.worker import Worker
from proxykeep.db.engine import make_engine
from proxykeep.db.migrate import migrate
from proxykeep.providers import txt

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from fakes.ionos import KEY as DNS_KEY  # noqa: E402 - the stand-ins live beside the other tests
from fakes.ionos import FakeIonos  # noqa: E402

FOLDER = os.environ.get("PROXYKEEP_LIVE_PEBBLE")
pytestmark = pytest.mark.skipif(not FOLDER, reason="PROXYKEEP_LIVE_PEBBLE not set (only in the npm-live CI job)")

KID, HMAC = "kid-1", b64(b"a test key of thirty-two bytes..")
NAMES = ("*.example.org", "example.org")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(port: int) -> None:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"nothing listens on port {port}")


def server_certificate(folder: Path) -> None:
    """ca.pem, cert.pem and key.pem for Pebble's own HTTPS (with the key identifiers Python
    asks for)."""
    now = datetime.now(UTC)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Pebble HTTPS CA")])

    def made(name, public, ca):
        usage = x509.KeyUsage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, content_commitment=False,
                              key_encipherment=False, data_encipherment=False, key_agreement=False,
                              encipher_only=False, decipher_only=False)
        return (x509.CertificateBuilder().subject_name(name).issuer_name(ca_name).public_key(public)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .add_extension(usage, critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                               critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                .sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))

    (folder / "ca.pem").write_bytes(made(ca_name, ca_key.public_key(), True))
    (folder / "cert.pem").write_bytes(
        made(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]), key.public_key(), False))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class Pebble:
    def __init__(self, folder: Path):
        self.acme, self.dns_api, mgmt, dns = (free_port() for _ in range(4))
        self.ca = folder / "ca.pem"
        server_certificate(folder)
        (folder / "config.json").write_text(json.dumps({"pebble": {
            "listenAddress": f"127.0.0.1:{self.acme}", "managementListenAddress": f"127.0.0.1:{mgmt}",
            "certificate": str(folder / "cert.pem"), "privateKey": str(folder / "key.pem"),
            "httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": True,
            "externalAccountMACKeys": {KID: HMAC}, "retryAfter": {"authz": 1, "order": 1}}}))
        self.url = f"https://localhost:{self.acme}/dir"
        env = {**os.environ, "PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "10", "PEBBLE_AUTHZREUSE": "100"}
        self.log = open(folder / "pebble.log", "wb")
        self.procs = [
            subprocess.Popen([f"{FOLDER}/pebble-challtestsrv", "-dns01", f"127.0.0.1:{dns}", "-http01", "",  # noqa: S603
                              "-https01", "", "-tlsalpn01", "", "-doh", "", "-management", f"127.0.0.1:{self.dns_api}"],
                             stdout=self.log, stderr=self.log),
            subprocess.Popen([f"{FOLDER}/pebble", "-config", str(folder / "config.json"),  # noqa: S603
                              "-dnsserver", f"127.0.0.1:{dns}"], stdout=self.log, stderr=self.log, env=env)]
        wait_for(self.dns_api)
        wait_for(self.acme)

    def txt(self, name: str, value: str) -> None:
        r = httpx.post(f"http://127.0.0.1:{self.dns_api}/set-txt", json={"host": name + ".", "value": value},
                       trust_env=False)
        assert r.status_code == 200

    def clear(self, name: str) -> None:
        httpx.post(f"http://127.0.0.1:{self.dns_api}/clear-txt", json={"host": name + "."}, trust_env=False)

    def stop(self) -> None:
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            p.wait(10)
        self.log.close()


@pytest.fixture(scope="module")
def pebble(tmp_path_factory):
    p = Pebble(tmp_path_factory.mktemp("pebble"))
    yield p
    p.stop()


@pytest.fixture
def settings(pebble, tmp_path):
    return config.load({"DATA_DIR": str(tmp_path), "ACME_DIRECTORY": pebble.url, "ACME_KEY_SECRET": "s" * 40,
                        "ACME_EAB_KID": KID, "ACME_EAB_HMAC": HMAC, "EXTRA_CA_FILE": str(pebble.ca),
                        "ACME_EMAIL": "admin@example.org"})


def trust(pebble) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(pebble.ca))


def test_register_twice_is_one_account(settings):
    with pytest.raises(account.TermsNotAccepted) as exc:
        account.register(settings, accept_terms=False)
    print(f"measured: terms {exc.value.terms}")
    assert not list(Path(settings.data_dir).glob("acme/*"))
    first = account.register(settings, accept_terms=True)
    again = account.register(settings, accept_terms=False)       # nothing to accept: it is there
    assert (first.created, again.created, first.url) == (True, False, again.url)
    states = [(c.name, c.state, c.detail) for c in account.check(settings)]
    assert states == [("directory", "ok", "detail.acme.binding"), ("account", "ok", "detail.acme.account")]


def test_account_found_again_after_its_address_was_lost(settings):
    first = account.register(settings, accept_terms=True)
    next(Path(settings.data_dir).glob("acme/*.json")).unlink()
    assert account.check(settings)[1].state == "ok"
    assert account.register(settings, accept_terms=False).url == first.url


def test_wrong_binding_is_refused(pebble):
    key = ec.generate_private_key(ec.SECP256R1())
    for eab in (None, (KID, b"another key of thirty-two bytes."), ("kid-9", mac_key(HMAC))):
        with AcmeClient(pebble.url, key, verify=trust(pebble)) as client:
            with pytest.raises(AcmeError) as exc:
                client.register(email=None, eab=eab)
            print(f"measured: binding {eab and eab[0]} -> {exc.value.status} {exc.value.problem}")
            assert exc.value.status in (400, 401, 403) and exc.value.type


def test_unknown_account_is_none(pebble):
    with AcmeClient(pebble.url, ec.generate_private_key(ec.SECP256R1()), verify=trust(pebble)) as client:
        assert client.find_account() is None


def test_account_of_another_client(settings, pebble):
    """Registered elsewhere with an RSA key: found by the key alone, without a binding, used for
    an order, and the other client keeps its access."""
    key = rsa.generate_private_key(65537, 2048)
    with AcmeClient(pebble.url, key, verify=trust(pebble)) as other:
        url = other.register(email=None, eab=(KID, mac_key(HMAC))).url
    account.register(settings, accept_terms=True)                 # the account that is no use
    got = account.adopt(settings, key, replace=True, standstill=nullcontext)
    keys = account.store(settings)
    mine = keys.account(pebble.url)
    assert got.kept and thumbprint(mine) == thumbprint(key) and keys.account_url(pebble.url, mine) == url
    with account.open_client(settings, mine, url) as client:
        order = client.new_order(("rsa.example.org",))
        auth = client.authorisation(order.authorisations[0])
        pebble.txt("_acme-challenge.rsa.example.org", client.dns_value(auth.dns))
        client.answer(auth.dns)
        for _ in range(60):
            order = client.order(order.url)
            if order.status != "pending":
                break
            time.sleep(0.5)
        assert order.status == READY
    with AcmeClient(pebble.url, key, url, verify=trust(pebble)) as other:
        assert other.read_account().status == "valid"


def test_wildcard_and_base_name_from_order_to_chain(settings, pebble):
    """The way of a real order: two TXT values at one name, finalise once, ask, fetch."""
    account.register(settings, accept_terms=True)
    keys = account.store(settings)
    key = keys.account(pebble.url)
    with account.open_client(settings, key, keys.account_url(pebble.url, key)) as client:
        order = client.new_order(NAMES)
        assert order.status == "pending" and len(order.authorisations) == 2
        auths = [client.authorisation(a) for a in order.authorisations]
        assert sorted((a.name, a.wildcard) for a in auths) == [("example.org", False), ("example.org", True)]
        assert {dns_name(n) for n in NAMES} == {"_acme-challenge.example.org"}
        key = keys.create_order("1")
        with pytest.raises(AcmeError) as exc:                      # our own check, nothing is sent
            client.finalize(order, keystore.csr_der(key, NAMES))
        assert exc.value.type == "orderNotReady" and exc.value.status is None
        for a in auths:
            pebble.txt("_acme-challenge.example.org", client.dns_value(a.dns))
        for a in auths:
            client.answer(a.dns)
        seen = []
        for _ in range(60):
            order = client.order(order.url)
            seen.append(order.status)
            if order.status != "pending":
                break
            time.sleep(0.5)
        assert order.status == READY, seen
        pebble.clear("_acme-challenge.example.org")
        done = client.finalize(order, keystore.csr_der(key, NAMES))
        seen.append(done.status)
        with pytest.raises(AcmeError) as exc:                      # an old view of the order: the CA says no
            client.finalize(order, keystore.csr_der(key, NAMES))
        print(f"measured: second finalise -> {exc.value.status} {exc.value.problem}")
        for _ in range(60):
            if done.status == VALID:
                break
            time.sleep(0.5)
            done = client.order(order.url)
            seen.append(done.status)
        print(f"measured: states {seen}, retry-after {done.retry_after}")
        chain = certs.load_all(client.certificate(done))
        second = client.new_order(NAMES)                          # the authorisations are used again
        reused = [client.authorisation(a) for a in second.authorisations]
        print(f"measured: second order {second.status}, authorisations {[a.status for a in reused]}")
        assert second.status == READY and [(a.status, a.dns) for a in reused] == [(VALID, None)] * 2
    leaf = chain[0]
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert sorted(names) == sorted(NAMES) and len(chain) >= 2
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert leaf.public_key().public_bytes(*spki) == keys.order("1").public_key().public_bytes(*spki)
    leaf.verify_directly_issued_by(chain[1])


def test_wrong_txt_record_makes_the_order_invalid(settings, pebble):
    account.register(settings, accept_terms=True)
    keys = account.store(settings)
    key = keys.account(pebble.url)
    with account.open_client(settings, key, keys.account_url(pebble.url, key)) as client:
        order = client.new_order(("wrong.example.org",))
        auth = client.authorisation(order.authorisations[0])
        pebble.txt("_acme-challenge.wrong.example.org", "nonsense")
        client.answer(auth.dns)
        for _ in range(60):
            order = client.order(order.url)
            if order.status != "pending":
                break
            time.sleep(0.5)
        auth = client.authorisation(order.authorisations[0])
    print(f"measured: order {order.status} {order.problem}; authorisation {auth.status} {auth.dns.problem}")
    assert (order.status, auth.status, auth.dns.status) == ("invalid", "invalid", "invalid")
    assert auth.dns.problem.type == "unauthorized"


def test_records_set_by_the_dns_provider(settings, pebble):
    """The way of part c, with the stand-in of the DNS API in front of Pebble's DNS server:
    the records the building block adds are the ones the CA looks for."""
    def publish(name, values):
        pebble.clear(name)
        for value in values:
            pebble.txt(name, value)
    names = ("*.dns.example.org", "dns.example.org")
    fake = FakeIonos("example.org")
    fake.changed = publish
    before = json.dumps(fake.zones)
    account.register(settings, accept_terms=True)
    key = account.store(settings).account(pebble.url)
    url = account.store(settings).account_url(pebble.url, key)
    dns = txt.open_provider(config.load({"ACME_DNS_PROVIDER": "ionos", "IONOS_API_KEY": DNS_KEY}),
                            transport=fake.transport())
    with account.open_client(settings, key, url) as client, dns:
        order = client.new_order(names)
        auths = [client.authorisation(a) for a in order.authorisations]
        records = [(dns_name(a.name), client.dns_value(a.dns)) for a in auths]
        for record in records:
            dns.add(*record)
        assert len(set(records)) == 2 and len(fake.values("_acme-challenge.dns.example.org")) == 2
        for a in auths:
            client.answer(a.dns)
        for _ in range(60):
            order = client.order(order.url)
            if order.status != "pending":
                break
            time.sleep(0.5)
        assert order.status == READY, order.problem
        assert [dns.remove(*record) for record in records] == [1, 1]
    assert json.dumps(fake.zones) == before


def test_background_job_from_order_to_certificate(settings, pebble):
    """The whole of part c with the real protocol: a new process at every look, the stand-in of
    the DNS API in front of Pebble's DNS server; then a second order on reused authorisations."""
    names = ("*.job.example.org", "job.example.org")
    fake = FakeIonos("example.org")
    record = "_acme-challenge.job.example.org"

    def publish(name, values):
        pebble.clear(name)
        for value in values:
            pebble.txt(name, value)
    fake.changed = publish
    before = json.dumps(fake.zones)
    account.register(settings, accept_terms=True)
    settings = replace(settings, acme_names=names, acme_dns_provider="ionos", ionos_api_key=DNS_KEY,
                       acme_dns_wait=10)
    engine = make_engine(f"sqlite:///{settings.data_dir}/job.sqlite")
    migrate(engine)
    clock = [datetime.now(UTC).replace(microsecond=0)]
    left = []
    for _ in range(2):
        order_id = orders.start(engine, names=names, directory=pebble.url,
                                store=account.store(settings).store_id(), actor="admin", at=clock[0])
        seen = []
        for _ in range(120):
            job = Worker(settings, engine, trust=certcheck.TrustStore((), 0, 0), load=lambda: None,
                         txt_transport=fake.transport(), clock=lambda: clock[0])
            job._auto_at = clock[0] + timedelta(days=1)                    # nobody asks NPM here
            job.tick()
            with engine.connect() as conn:
                o = orders.get(conn, order_id)
            seen.append(o.status if o.error is None else f"{o.status}:{o.error}")
            if not o.running:
                break
            clock[0] = max(clock[0], o.next_at)
            time.sleep(0.3)
        print(f"measured: job {seen}")
        assert o.status == orders.FETCHED, (o.error, o.params)
        info = certs.read(o.certificate)
        assert set(info.names) == set(names) and o.not_after == info.not_after
        left.append(o.sha256)
        while o.next_at is not None:                                       # the second removal of the records
            clock[0] = max(clock[0], o.next_at)
            job.tick()
            with engine.connect() as conn:
                o = orders.get(conn, order_id)
        assert o.records == () and fake.values(record) == []
    engine.dispose()
    assert len(set(left)) == 2 and json.dumps(fake.zones) == before
