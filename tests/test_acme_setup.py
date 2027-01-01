# SPDX-License-Identifier: GPL-3.0-or-later
"""The set-up page for orders (stage 4e): what is missing, the account with EAB values that are
kept nowhere, an account taken over, the trial of the DNS provider."""

import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_orders import ENV, RECORD, Site, automatic, main_ends_in, make  # noqa: F401 - make is a fixture

from proxykeep import runs
from proxykeep.acme import account, jws, worker
from proxykeep.acme.keystore import KeyStoreError

from fakes.acme import KID, MAC, b64
from webhelp import token

PAGE = "/orders/setup"
NO_EAB = {"ACME_EAB_KID": None, "ACME_EAB_HMAC": None}


@pytest.fixture
def bare(make, monkeypatch):  # noqa: F811
    """An installation without an account at the CA."""
    def build(env=None, **kw) -> Site:
        with monkeypatch.context() as m:
            m.setattr(account, "register", lambda *args, **kw: None)
            return make({**NO_EAB, **(env or {})}, **kw)
    return build


def page(site, lang="en") -> str:
    r = site.c.get(PAGE, headers={"accept-language": lang})
    assert r.status_code == 200
    return r.text


def send(site, what, **data):
    return site.c.post(f"{PAGE}/{what}", headers={"accept-language": "en"},
                       data={"csrf_token": token(page(site), f"{PAGE}/{what}"), **data})


def has_account(site) -> bool:
    try:
        account.store(site.settings).account(site.settings.acme_directory)
    except KeyStoreError:
        return False
    return True


def pem_of(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def elsewhere(site):
    """An account another client has at the same CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    with account.open_client(site.settings, key, None, transport=site.ca.transport()) as client:
        client.register(email=None, eab=(KID, MAC))
    return key


# --- what is missing ----------------------------------------------------------------------------

def test_nothing_is_set(settings_factory):
    from webhelp import make_client, setup_account
    c = make_client(settings_factory(NPM_URL="http://npm.example.org:81", DNS_PROVIDER="none"))
    setup_account(c)
    text = c.get(PAGE).text
    for name in ("ACME_DIRECTORY", "ACME_KEY_SECRET", "ACME_NAMES", "ACME_DNS_PROVIDER"):
        assert name in text
    assert 'id="setup-ready"' not in text and "<form method=\"post\" action=\"/orders/setup" not in text
    assert 'href="/orders/setup"' in c.get("/connection").text and 'href="/orders/setup"' in c.get("/orders").text


def test_all_there(site_ready):
    site, calls = site_ready, len(site_ready.ca.calls)
    text = page(site)
    assert 'id="setup-ready"' in text and "ca.example.org" in text and "*.example.org, example.org" in text
    assert len(site.ca.calls) == calls and 'name="kid"' not in text and 'name="replace"' in text
    for secret in (ENV["ACME_KEY_SECRET"], ENV["IONOS_API_KEY"], ENV["ACME_EAB_HMAC"]):
        assert secret not in text


@pytest.fixture
def site_ready(make):  # noqa: F811
    return make()


def test_pages_and_buttons_need_sign_in_and_token(site_ready, monkeypatch):
    c = site_ready.c
    monkeypatch.setattr(account, "recover", lambda *args: False)         # every form is on the page
    text = page(site_ready)
    for what in ("account", "adopt", "check", "dns"):
        assert c.post(f"{PAGE}/{what}", data={"csrf_token": "x"}).status_code == 403
        assert c.post(f"{PAGE}/{what}", data={"csrf_token": token(text, f"{PAGE}/{what}")},
                      headers={"origin": "https://evil.example.net"}).status_code == 403
    c.cookies.clear()
    assert c.get(PAGE).headers["location"] == "/login"
    for what in ("account", "adopt", "check", "dns"):
        assert c.post(f"{PAGE}/{what}", data={}).headers["location"] == "/login"
    assert not [x for x in site_ready.dns.calls if not x.startswith("GET")]


# --- the account --------------------------------------------------------------------------------

def test_create_with_the_values_of_the_form(bare, caplog, tmp_path):
    caplog.set_level(logging.DEBUG)
    site = bare()
    assert "https://ca.example.org/terms" in page(site) and not has_account(site)
    r = send(site, "account", kid=f" {KID} ", hmac=b64(MAC), accept="1")
    assert r.status_code == 303 and r.headers["location"] == f"{PAGE}?done=created", r.text
    assert has_account(site) and len(site.ca.accounts) == 1
    text = site.c.get(r.headers["location"]).text
    assert 'id="setup-done"' in text and 'id="setup-ready"' in text
    assert site.start()                                        # without a restart
    assert b64(MAC) not in caplog.text and b64(MAC) not in text
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert files and not [p for p in files if b64(MAC).encode() in p.read_bytes() or MAC in p.read_bytes()]


def test_create_with_the_values_of_the_environment(bare):
    site = bare({"ACME_EAB_KID": KID, "ACME_EAB_HMAC": b64(MAC)})
    assert "ACME_EAB_KID" in page(site)
    assert send(site, "account", accept="1").status_code == 303 and has_account(site)


@pytest.mark.parametrize("data, error", [
    ({"kid": KID, "hmac": b64(MAC)}, "only if you accept its terms"),
    ({"accept": "1"}, "enter both EAB values"),
    ({"kid": KID, "accept": "1"}, "or neither"),
    ({"hmac": b64(MAC), "accept": "1"}, "or neither"),
    ({"kid": "a\u00e4", "hmac": b64(MAC), "accept": "1"}, "printable ASCII"),
    ({"kid": KID, "hmac": "no key!", "accept": "1"}, "base64url"),
])
def test_create_refused_here(bare, data, error):
    site = bare()
    r = send(site, "account", **data)
    assert r.status_code == 400 and error in r.text and 'id="setup-error-account"' in r.text
    assert not has_account(site) and site.ca.accounts == {} and (data.get("hmac") or "-none-") not in r.text


def test_create_refused_by_the_ca(bare):
    site = bare()
    r = send(site, "account", kid=KID, hmac=b64(b"another key of thirty-two bytes!"), accept="1")
    assert r.status_code == 502 and "one registration only" in r.text and site.ca.accounts == {}
    assert send(site, "account", kid=KID, hmac=b64(MAC), accept="1").status_code == 303      # the key made then is used


def test_refused_then_taken_over(bare):
    """What happened at a commercial CA: another client had used the binding up."""
    site = bare()
    key = elsewhere(site)
    send(site, "account", kid=KID, hmac=b64(b"another key of thirty-two bytes!"), accept="1")
    text = page(site)
    assert 'id="setup-ready"' not in text and 'name="kid"' in text and 'name="replace"' in text
    assert worker.missing(site.settings) == ["account"]                 # nor does an order start
    assert 'id="order-need"' in site.c.get("/orders").text
    assert send(site, "adopt", key=pem_of(key), replace="1").status_code == 303
    assert 'id="setup-ready"' in page(site)


def lose_address(site) -> None:
    next(site.folder.glob("account-*.json")).unlink()


def test_lost_address_is_asked_for_again(site_ready):
    site = site_ready
    lose_address(site)
    assert worker.missing(site.settings) == ["account"]
    site.ca.hook = lambda method, path: httpx.Response(503)
    text = page(site)
    assert "HTTP 503" in text and 'id="setup-ready"' not in text
    site.ca.hook = lambda method, path: httpx.Response(403, json={"type": "urn:ietf:params:acme:error:unauthorized"}) \
        if path == "/new-account" else None
    assert 'name="kid"' in page(site)
    site.ca.hook = None
    assert 'id="setup-ready"' in page(site) and worker.missing(site.settings) == []


def test_lost_address_does_not_end_the_renewal(site_ready):
    lose_address(site_ready)
    main_ends_in(site_ready, 15)
    assert automatic(site_ready).automatic


def test_closed_account_is_none_to_order_with(site_ready):
    site = site_ready
    lose_address(site)
    for a in site.ca.accounts.values():
        a["status"] = "deactivated"
    r = send(site, "account", accept="1")
    assert r.status_code == 502 and "closed" in r.text and 'id="setup-ready"' not in r.text
    assert worker.missing(site.settings) == ["account"]


def test_account_key_that_does_not_open(make):  # noqa: F811
    site = make()
    site.settings = replace(site.settings, acme_key_secret="t" * 40)
    site.restart()
    text = page(site)
    assert "does not open with this ACME_KEY_SECRET" in text and 'name="kid"' not in text
    assert 'name="replace"' in text and 'id="setup-ready"' not in text


def test_no_binding_wanted(bare):
    site = bare()
    site.ca.binding = False
    assert "does not ask for an external account binding" in page(site)
    assert send(site, "account", accept="1").status_code == 303 and has_account(site)


def test_ca_is_away(bare):
    site = bare()
    site.ca.hook = lambda method, path: httpx.Response(503)
    text = page(site)
    assert 'id="setup-offline"' in text and 'name="kid"' not in text and "HTTP 503" in text


def test_terms_are_a_link_only_to_a_web_page(bare):
    site = bare()
    site.ca.terms = "javascript:alert(1)"
    text = page(site)
    assert "javascript:alert(1)" in text and 'href="javascript' not in text
    site.ca.terms = "https://[ca"
    assert "https://[ca" in page(site)


def test_two_clicks_make_one_account(bare):
    site = bare()
    text = page(site)
    data = {"csrf_token": token(text, f"{PAGE}/account"), "kid": KID, "hmac": b64(MAC), "accept": "1"}
    gate = threading.Barrier(2)

    def click(_):
        gate.wait()
        return site.c.post(f"{PAGE}/account", data=data).headers.get("location")
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(click, range(2))) == [f"{PAGE}?done=created", f"{PAGE}?done=found"]
    assert len(site.ca.accounts) == 1


# --- an account taken over ----------------------------------------------------------------------

@pytest.mark.parametrize("form", ["pem", "jwk"])
def test_take_over(bare, form, caplog):
    site = bare()
    key = elsewhere(site)
    numbers = key.private_numbers()
    size = lambda n: b64(n.to_bytes(32, "big"))  # noqa: E731
    secret = pem_of(key) if form == "pem" else json.dumps({
        "kty": "EC", "crv": "P-256", "x": size(numbers.public_numbers.x), "y": size(numbers.public_numbers.y),
        "d": size(numbers.private_value)})
    r = send(site, "adopt", key=secret)
    assert r.status_code == 303 and r.headers["location"] == f"{PAGE}?done=adopted"
    mine = account.store(site.settings).account(site.settings.acme_directory)
    assert jws.thumbprint(mine) == jws.thumbprint(key) and 'id="setup-ready"' in page(site)
    assert size(numbers.private_value) not in caplog.text and "PRIVATE KEY" not in caplog.text


def test_take_over_only_replaces_when_told(site_ready):
    site = site_ready
    key, before = elsewhere(site), account.store(site.settings).account(site.settings.acme_directory)

    def mine():
        return jws.thumbprint(account.store(site.settings).account(site.settings.acme_directory))
    r = send(site, "adopt", key=pem_of(key))
    assert r.status_code == 409 and "Tick the box" in r.text and mine() == jws.thumbprint(before)
    assert "PRIVATE KEY" not in r.text
    i = site.start()
    r = send(site, "adopt", key=pem_of(key), replace="1")
    assert r.status_code == 409 and "An order is running" in r.text and mine() == jws.thumbprint(before)
    site.end(i)
    holder = runs.acquire(site.engine, name=worker.LOCK)
    assert "background job is at work" in send(site, "adopt", key=pem_of(key), replace="1").text
    runs.release(site.engine, holder, name=worker.LOCK)
    assert send(site, "adopt", key=pem_of(key), replace="1").status_code == 303 and mine() == jws.thumbprint(key)
    assert len(list(site.folder.glob("*.old-*"))) == 1


@pytest.mark.parametrize("text, error", [("nonsense", "no private key"), ("", "no private key"), (None, "no account")])
def test_take_over_refused(bare, text, error):
    site = bare()
    text = pem_of(ec.generate_private_key(ec.SECP256R1())) if text is None else text
    r = send(site, "adopt", key=text)
    assert r.status_code in (400, 409) and error in r.text and not has_account(site)
    assert "PRIVATE KEY" not in r.text and 'id="setup-adopt" open' in r.text


def test_key_as_a_file_part_is_refused(site_ready):
    """Starlette would write it to a temporary file."""
    r = site_ready.c.post(f"{PAGE}/adopt", files={"key": ("key.pem", b"x")})
    assert r.status_code == 415


# --- looking and trying -------------------------------------------------------------------------

def test_check(site_ready):
    text = send(site_ready, "check").text
    assert "Account valid" in text and "IONOS answers, zones: 1" in text
    assert not [c for c in site_ready.dns.calls if not c.startswith("GET")]


def test_dns_trial(site_ready):
    site = site_ready
    assert page(site).count("<option") == 1                    # the wildcard and its base share one place
    r = send(site, "dns", place="example.org")
    assert r.status_code == 200 and "It works" in r.text and RECORD in r.text and r.text.count(" ms</td>") == 8
    assert site.dns.values(RECORD) == [] and [c for c in site.dns.calls if c.startswith("POST")]


def test_dns_trial_says_what_failed(site_ready):
    site = site_ready
    site.dns.hook = lambda request: httpx.Response(500) if request.method == "DELETE" else None
    r = send(site, "dns", place="example.org")
    assert "Not everything went well" in r.text and "HTTP 500" in r.text and "1 found, 0 expected" in r.text
    assert len(site.dns.values(RECORD)) == 2


def test_dns_trial_of_a_name_too_long_for_a_record(make):  # noqa: F811
    name = ".".join(["a" * 60] * 3 + ["b" * 45, "example.org"])
    site = make({"ACME_NAMES": name})
    assert send(site, "dns", place=name).status_code == 400 and site.dns.calls == []


def test_dns_trial_does_not_wait_for_every_call(site_ready):
    """A provider that does not answer: what was tried is cleaned up, nothing else is."""
    def hook(request):
        raise httpx.ReadTimeout("")
    site_ready.dns.hook = hook
    r = send(site_ready, "dns", place="example.org")
    assert "Not everything went well" in r.text and r.text.count(" ms</td>") == 3
    assert len(site_ready.dns.calls) == 3


def test_dns_trial_only_at_own_names_and_one_at_a_time(site_ready):
    site = site_ready
    for place in ("example.net", "*.example.org", ""):
        assert send(site, "dns", place=place).status_code == 400
    with site.c.app.state.pk.dns_trial:
        assert send(site, "dns", place="example.org").status_code == 409
    assert not [c for c in site.dns.calls if c.startswith("POST")]
    for _ in range(2):
        assert send(site, "dns", place="example.org").status_code == 200
