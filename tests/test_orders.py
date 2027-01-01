# SPDX-License-Identifier: GPL-3.0-or-later
"""Orders at the ACME CA (stage 4c), against SQLite and MySQL: the background job from the
click to the fetched certificate, stops and lost answers at every point, what is written down
before it is done, cleaning up, ordering by itself, and the pages up to the upload into NPM."""

import json
import logging
import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from proxykeep import certcheck, certs, config, runs, sshdeliver, sshpush, sshtargets, upload
from proxykeep.acme import account, orders, worker
from proxykeep.acme.keystore import KeyStore, KeyStoreError
from proxykeep.acme.worker import LOCK, LockLost
from proxykeep.db.tables import acme_order, cert_action
from proxykeep.providers import txt

import scenario
from certgen import leaf, pem
from fakes.acme import DIRECTORY, KID, MAC, FakeAcme, b64
from fakes.ionos import KEY as DNS_KEY
from fakes.ionos import FakeIonos, error
from switchhelp import FakeProbe, trust
from webhelp import login, make_client, setup_account, token

RECORD = "_acme-challenge.example.org"
ENV = {"NPM_URL": "http://npm.example.org:81", "NPM_USER": "proxykeep@example.org", "NPM_PASSWORD": "npm-password-123",
       "DNS_PROVIDER": "none", "DOMAINS": "example.org", "ACME_DIRECTORY": DIRECTORY, "ACME_KEY_SECRET": "s" * 40,
       "ACME_EAB_KID": KID, "ACME_EAB_HMAC": b64(MAC), "ACME_DNS_PROVIDER": "ionos", "IONOS_API_KEY": DNS_KEY,
       "ACME_NAMES": "*.example.org,example.org"}


class Site:
    def __init__(self, settings, tmp_path, **kw):
        self.ca, self.dns, self.npm = FakeAcme(), FakeIonos(), scenario.npm()
        self.npm.certs = [c for c in self.npm.certs if c["id"] not in (27, 30)]      # no successor there yet
        self.dns.changed = lambda name, values: setattr(self.ca, "txt", set(values))
        self.at = datetime.now(UTC).replace(microsecond=0)
        self.settings, self.folder = settings, Path(tmp_path, "acme")
        self.kw = {"npm_transport": self.npm.transport(), "trust": trust(), "spawn": lambda w: w(),
                   "probe": FakeProbe(self.npm), "sleep": lambda s: None, "acme_transport": self.ca.transport(),
                   "txt_transport": self.dns.transport(), "clock": lambda: self.at, **kw}
        if settings.acme_configured:
            account.register(settings, accept_terms=True, transport=self.ca.transport())
        self.c = make_client(settings, **self.kw)
        setup_account(self.c)
        self.worker._auto_at = self.at + timedelta(days=9999)          # only where a test asks for it

    @property
    def worker(self) -> worker.Worker:
        return self.c.app.state.pk.worker

    @property
    def engine(self):
        return self.c.app.state.pk.engine

    def restart(self) -> None:
        """A new process on the same data."""
        self.c = make_client(self.settings, **self.kw)
        login(self.c)
        self.worker._auto_at = self.at + timedelta(days=9999)

    def start(self) -> int:
        r = self.post("/orders/new", page="/orders")
        assert r.status_code == 303, r.text
        return int(r.headers["location"].rsplit("/", 1)[1])

    def get(self, order_id: int) -> orders.Order:
        with self.engine.connect() as conn:
            return orders.get(conn, order_id)

    def post(self, action: str, page: str, **data):
        return self.c.post(action, data={"csrf_token": token(self.c.get(page).text, action), **data})

    def end(self, order_id: int):
        """The red button, whatever it says right now."""
        what = re.search(r'name="what" value="(\w+)"', self.c.get(f"/orders/{order_id}").text).group(1)
        return self.post(f"/orders/{order_id}/end", page=f"/orders/{order_id}", what=what)

    def tick(self, order_id: int | None = None) -> orders.Order | None:
        """Let the time pass until the order is due, then one look."""
        if order_id is not None and (due := self.get(order_id).next_at) is not None:
            self.at = max(self.at, due)
        self.worker.tick()
        return self.get(order_id) if order_id is not None else None

    def drive(self, order_id: int, *until: str, steps: int = 40) -> orders.Order:
        for _ in range(steps):
            o = self.tick(order_id)
            if o.status in until:
                return o
        raise AssertionError(f"still {o.status} {o.error} {o.params}")

    def settle(self, order_id: int) -> orders.Order:
        """Until the background job has nothing left to do with it."""
        for _ in range(40):
            o = self.get(order_id)
            if o.next_at is None:
                return o
            self.tick(order_id)
        raise AssertionError("never settles")

    def keys(self) -> list[str]:
        return sorted(p.name for p in self.folder.glob(".*order-*")) + sorted(p.name for p in
                                                                             self.folder.glob("order-*"))


@pytest.fixture
def make(settings_factory, tmp_path):
    def build(env=None, **kw) -> Site:
        merged = {k: v for k, v in {**ENV, **(env or {})}.items() if v is not None}
        return Site(settings_factory(**merged), tmp_path, **kw)
    return build


@pytest.fixture
def site(make):
    return make()


# --- settings and rules -------------------------------------------------------------------------

def test_settings():
    s = config.load({"ACME_NAMES": " *.Example.org , example.org.,", "ACME_RENEW_DAYS": "0", "ACME_DNS_WAIT": "10"})
    assert (s.acme_names, s.acme_renew_days, s.acme_dns_wait) == (("*.example.org", "example.org"), 0, 10)
    s = config.load({})
    assert (s.acme_names, s.acme_renew_days, s.acme_dns_wait) == ((), 20, 120)
    for env in ({"ACME_NAMES": "*.*.example.org"}, {"ACME_NAMES": "example"},
                {"ACME_NAMES": "a.example.org,A.example.org"},
                {"ACME_NAMES": ",".join(f"n{i}.example.org" for i in range(101))}, {"ACME_NAMES": "ex ample.org"},
                {"ACME_NAMES": ".".join(["a" * 59] * 4)[:232] + ".example"},
                {"ACME_RENEW_DAYS": "-1"}, {"ACME_DNS_WAIT": "9"}, {"ACME_DNS_WAIT": "soon"}):
        with pytest.raises(config.ConfigError):
            config.load(env)


@pytest.mark.parametrize("gain,left,want", [
    (90, 18, True), (7, 18, True), (6.9, 18, False), (1, 18, False), (0, 18, False), (-5, 18, False),
    (1, 3, True), (1, 3.1, False), (0, 2, False), (-1, 2, False), (30, -2, True), (1, -2, False), (3, -2, True)])
def test_successor(gain, left, want):
    at = datetime(2026, 6, 1, tzinfo=UTC)
    main = at + timedelta(days=left)
    assert orders.is_successor(main + timedelta(days=gain), main, at) is want


def test_successor_without_a_main_certificate():
    at = datetime(2026, 6, 1, tzinfo=UTC)
    assert orders.is_successor(at + timedelta(days=1), None, at) and not orders.is_successor(None, None, at)


# --- from the click to the certificate ----------------------------------------------------------

def test_order_to_certificate(site, caplog):
    caplog.set_level(logging.DEBUG)
    i = site.start()
    assert site.get(i).status == "new" and site.ca.orders == [] and site.keys() == []
    o = site.tick(i)
    assert (o.status, o.error, len(o.records)) == ("dns", None, 2)
    assert sorted(site.dns.values(RECORD)) == sorted(v for _n, v in o.records)
    assert o.next_at - o.records_at == timedelta(seconds=120) and o.answered_at is None
    calls = len(site.ca.calls)
    site.worker.tick()                                       # not due: nobody is asked
    assert len(site.ca.calls) == calls and site.keys() == [f"order-{i}.pem"]
    o = site.tick(i)
    assert (o.status, o.answered_at) == ("checking", site.at)
    o = site.tick(i)
    assert o.status == "issuing" and site.dns.values(RECORD) == [] and o.removals == 1
    waits = []
    while o.status == "issuing":
        before = site.at
        o = site.tick(i)
        waits.append((site.at - before).total_seconds())
    assert o.status == "fetched" and waits == [60, 120, 240]
    assert set(certs.info(certs.load_all(o.certificate)[0]).names) == {"*.example.org", "example.org"}
    assert o.records == () and o.next_at is None and not o.key_gone and site.keys() == [f"order-{i}.pem"]
    assert [x for x in site.ca.calls if "finalize" in x] == ["POST /finalize/0"]
    text = caplog.text + json.dumps(raw(site, i), default=str)
    assert "PRIVATE KEY" not in text and DNS_KEY not in text and "s" * 40 not in text


def raw(site, order_id) -> dict:
    with site.engine.connect() as conn:
        return dict(conn.execute(select(acme_order).where(acme_order.c.id == order_id)).first()._mapping)


def test_restart_at_every_step(site):
    i = site.start()
    seen = []
    for _ in range(12):
        site.restart()
        seen.append(site.tick(i).status)
        if seen[-1] == "fetched":
            break
    assert seen[-1] == "fetched" and len(site.ca.orders) == 1
    assert sum("finalize" in x for x in site.ca.calls) == 1 and site.dns.values(RECORD) == []


@pytest.mark.parametrize("n", range(1, 26))
def test_stopped_before_any_call(make, n):
    """The process ends before its n-th call to the outside; the next one goes on, places at
    most the one order it had not written down yet a second time, and nothing stays behind."""
    site = make()
    i = site.start()
    left = n

    def beat(real):
        def wrapped(self):
            nonlocal left
            left -= 1
            if left == 0:
                raise LockLost
            real(self)
        return wrapped
    mp = pytest.MonkeyPatch()
    mp.setattr(worker.Worker, "_beat", beat(worker.Worker._beat))
    try:
        while left > 0 and site.get(i).status != "fetched":
            site.tick(i)
    finally:
        mp.undo()
    site.restart()
    o = site.drive(i, "fetched")
    assert o.certificate and len(site.ca.orders) == 1
    assert site.settle(i).records == () and site.dns.values(RECORD) == []


def test_records_are_written_down_before_they_are_added(site):
    i = site.start()
    seen = []

    def hook(request):
        if request.method == "POST":
            seen.append(len(site.get(i).records))
    site.dns.hook = hook
    site.tick(i)
    assert seen == [2, 2]


def test_key_is_there_before_the_order_is_sent(site):
    i = site.start()
    seen = []
    site.ca.hook = lambda m, p: seen.append(site.keys()) if p == "/new-order" else None
    site.tick(i)
    assert seen == [[f"order-{i}.pem"]]


def test_lost_answer_to_the_order(site):
    i = site.start()
    site.ca.hook = lambda m, p: httpx.Response(502) if p == "/new-order" else None
    o = site.tick(i)
    assert (o.status, o.error, o.params["status"], o.tries) == ("new", "ca", 502, 1)
    assert (o.next_at - site.at) == timedelta(minutes=1)
    waits = []
    for _ in range(6):
        o = site.tick(i)
        waits.append((o.next_at - site.at).total_seconds() / 60)
    assert waits == [2, 4, 8, 15, 15, 15]
    site.ca.hook = None
    assert site.tick(i).error is None
    assert site.drive(i, "fetched").error is None


@pytest.mark.parametrize("arrived", [True, False])
def test_lost_answer_to_finalise(site, arrived):
    i = site.start()
    lost = []

    def hook(method, path):
        if path.startswith("/finalize") and not lost:
            lost.append(1)
            if arrived:
                site.ca.orders[0].update(status="processing", pem=None)
            return httpx.Response(504)
    site.ca.hook = hook
    o = site.drive(i, "ready")
    assert o.error == "ca" and lost
    if arrived:                                               # no second hand-in, only questions
        o = site.tick(i)
        assert (o.status, o.error) == ("issuing", None)
        assert sum("finalize" in x for x in site.ca.calls) == 1
    else:
        assert site.drive(i, "fetched")
        assert sum("finalize" in x for x in site.ca.calls) == 2


def test_ca_still_busy_with_another_order(site):
    i = site.start()
    site.ca.orders.append({"n": 0, "status": "processing"})
    o = site.drive(i, "ready")
    assert o.error == "busy" and "Failed to obtain certificate" in o.params["detail"]
    assert o.next_at - site.at == timedelta(minutes=15)
    site.ca.orders[0]["status"] = "valid"
    assert site.drive(i, "fetched").error is None


def test_refused_order_fails_with_the_words_of_the_ca(site):
    i = site.start()
    site.ca.hook = lambda m, p: httpx.Response(403, json={
        "type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "No <b>certificate</b> for you"},
        headers={"Replay-Nonce": site.ca.nonce()}) if p == "/new-order" else None
    o = site.tick(i)
    assert (o.status, o.error, o.params["type"]) == ("failed", "refused", "rejectedIdentifier")
    html = site.c.get(f"/orders/{i}").text
    assert "No &lt;b&gt;certificate&lt;/b&gt; for you" in html
    assert site.settle(i).key_gone and site.keys() == []
    assert "Order 1 at the CA failed" in site.c.get("/", headers={"accept-language": "en"}).text
    assert site.start() == i + 1


def test_rate_limit_waits_as_long_as_the_ca_says(site):
    i = site.start()
    site.ca.hook = lambda m, p: httpx.Response(429, headers={"Retry-After": "1800"}) if p == "/new-order" else None
    o = site.tick(i)
    assert (o.status, o.error) == ("new", "ca") and o.next_at - site.at == timedelta(minutes=30)


def test_wrong_record_ends_the_order(site):
    i = site.start()
    site.tick(i)
    site.ca.txt = set()
    o = site.drive(i, "failed")
    assert (o.error, o.params["type"], o.params["name"]) == ("invalid", "unauthorized", "example.org")
    assert "Correct value not found" in site.c.get(f"/orders/{i}").text
    o = site.settle(i)
    assert o.key_gone and o.records == () and o.removals == 1 and site.dns.values(RECORD) == [] and site.keys() == []


def test_name_that_was_not_ordered(site):
    """A record for it would go into our zone."""
    i = site.start()
    site.worker.tick()
    j = i
    site.ca.orders[0]["auths"][0]["name"] = "www.example.org"
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(records=None, records_at=None))
    o = site.drive(j, "failed")
    assert o.error == "strange" and o.params["name"] == "www.example.org"
    assert site.dns.values("_acme-challenge.www.example.org") == []


def test_dns_provider_refuses_and_recovers(site):
    i = site.start()
    site.dns.hook = lambda r: error(401, "UNAUTHORIZED")
    o = site.tick(i)
    assert (o.status, o.error, o.params["code"], o.records_at) == ("dns", "dns", "UNAUTHORIZED", None)
    waits = []
    for _ in range(6):                                        # less and less often
        before = site.at
        site.tick(i)
        waits.append((site.at - before).total_seconds() / 60)
    assert waits == [1, 2, 4, 8, 15, 15]
    assert "UNAUTHORIZED" in site.c.get(f"/orders/{i}").text
    assert "keeps trying" in site.c.get("/", headers={"accept-language": "en"}).text
    site.dns.hook = None
    assert site.drive(i, "fetched") and len(site.ca.orders) == 1


def test_given_up_after_a_week_of_issuing(site):
    i = site.start()
    site.ca.processing_polls = 10 ** 6
    site.drive(i, "issuing")
    begun = site.get(i).handed_in_at
    o = site.drive(i, "failed", steps=800)
    assert (o.error, o.params) == ("too_long", {"hours": 168})
    assert timedelta(days=7) < site.at - begun < timedelta(days=7, minutes=16)
    assert sum("finalize" in x for x in site.ca.calls) == 1


def test_given_up_after_three_days_before_that(site):
    """And the page still says what it was waiting for."""
    i = site.start()
    site.dns.hook = lambda r: error(401, "UNAUTHORIZED")
    o = site.drive(i, "failed", steps=400)
    assert (o.error, o.params["hours"], o.params["last"]) == ("too_long", 72, "dns")
    assert timedelta(days=3) < site.at - o.started_at < timedelta(days=3, minutes=16)
    site.c.get("/lang/en")
    text = site.c.get(f"/orders/{i}").text
    assert "Given up after 72 hours" in text and "UNAUTHORIZED" in text and "keeps trying" not in text


@pytest.mark.parametrize("days", [3.1, 30])
def test_certificate_that_waited_at_the_ca_is_fetched(site, days):
    """The container was off for longer than an order may last: first ask, then give up."""
    i = site.start()
    site.drive(i, "issuing")
    site.ca.processing_polls = 0
    site.at += timedelta(days=days)
    site.restart()
    assert site.tick(i).status == "fetched" and site.keys()


@pytest.mark.parametrize("path,days", [("/directory", 8), ("/cert/", 8), ("/directory", 40), ("/cert/", 40)])
def test_one_failed_look_at_an_old_order_costs_nothing(site, path, days):
    i = site.start()
    site.drive(i, "issuing")
    with site.engine.begin() as conn:                         # asked for days before that
        conn.execute(acme_order.update().values(tries=500))
    site.ca.processing_polls = 0
    site.at += timedelta(days=days)
    site.restart()
    site.ca.hook = lambda m, p: httpx.Response(503) if p.startswith(path) else None
    for _ in range(50):
        o = site.tick(i)
    assert (o.status, o.error) == ("issuing", "ca") and site.keys()
    site.ca.hook = None
    assert site.drive(i, "fetched")


def test_outage_then_a_long_pause_then_one_failed_look(site):
    """The failed looks before the pause do not count for the time after it."""
    i = site.start()
    site.drive(i, "issuing")
    site.ca.hook = lambda m, p: httpx.Response(503)
    while site.get(i).tries < 120 or site.get(i).error is None:
        site.tick(i)
    site.at += timedelta(days=20)
    site.restart()
    o = site.tick(i)
    assert (o.status, o.error, o.tries) == ("issuing", "ca", 1) and site.keys()
    site.ca.hook, site.ca.processing_polls = None, 0
    assert site.drive(i, "fetched")


def test_silent_ca_is_given_up_after_two_weeks(site):
    i = site.start()
    site.drive(i, "issuing")
    site.ca.hook = lambda m, p: httpx.Response(503)
    o = site.drive(i, "failed", steps=1500)
    assert o.params["hours"] == 14 * 24
    assert timedelta(days=14) < site.at - o.handed_in_at < timedelta(days=14, minutes=16)


@pytest.mark.parametrize("lost", [False, True])
def test_late_request_gets_its_full_time(site, lost):
    """Handed in when the order is almost seven days old, with or without an answer: the time
    for the certificate starts there."""
    i = site.start()
    site.ca.orders.append({"n": 0, "status": "processing"})
    site.drive(i, "ready")
    begun, site.ca.processing_polls = site.at, 10 ** 6
    site.at += timedelta(days=6, hours=23)
    site.ca.orders[0]["status"] = "valid"
    if lost:
        real = site.ca.finalize

        def answer(order, payload):
            real(order, payload)
            return httpx.Response(504)
        site.ca.finalize = answer
    o = site.tick(i)
    assert o.status == ("ready" if lost else "issuing") and o.handed_in_at == site.at
    while site.at - begun < timedelta(days=13):
        o = site.tick(i)
        assert o.status == "issuing" and site.keys()
    site.ca.processing_polls = 0
    assert site.drive(i, "fetched")


def test_order_the_ca_keeps_ready_for_a_week(site):
    """It never took the request: given up without sending one more."""
    i = site.start()
    site.ca.orders.append({"n": 0, "status": "processing"})
    site.drive(i, "ready")
    site.at += timedelta(days=8)
    site.ca.orders[0]["status"] = "valid"
    count = sum("finalize" in x for x in site.ca.calls)
    o = site.tick(i)
    assert (o.status, o.params["hours"], o.params["last"]) == ("failed", 168, "busy")
    assert sum("finalize" in x for x in site.ca.calls) == count


def test_order_the_ca_declares_invalid_while_issuing(site):
    i = site.start()
    site.drive(i, "issuing")
    site.ca.orders[0].update(status="invalid", error={"type": "urn:ietf:params:acme:error:rejectedIdentifier",
                                                      "detail": "no"})
    o = site.tick(i)
    assert (o.status, o.error, o.params["type"]) == ("failed", "invalid", "rejectedIdentifier")


def refusal(site, kind="unauthorized", status=403, **headers):
    return httpx.Response(status, json={"type": f"urn:ietf:params:acme:error:{kind}", "detail": "not now"},
                          headers={"Replay-Nonce": site.ca.nonce(), **headers})


@pytest.mark.parametrize("path", ["/order/", "/cert/"])
def test_refused_question_does_not_cost_the_certificate(site, path):
    i = site.start()
    site.drive(i, "issuing")
    site.ca.hook = lambda m, p: refusal(site) if p.startswith(path) else None
    for _ in range(8):
        o = site.tick(i)
    assert (o.status, o.error, o.params["detail"]) == ("issuing", "refused", "not now") and site.keys()
    site.ca.hook = None
    assert site.drive(i, "fetched").error is None


def test_lost_answer_to_finalise_then_a_refusal(site):
    """It is not known whether the CA has the request: the key stays as well."""
    i = site.start()
    site.ca.hook = lambda m, p: httpx.Response(504) if p.startswith("/finalize") else None
    site.drive(i, "ready")
    site.ca.hook = lambda m, p: refusal(site) if p.startswith("/order/") else None
    o = site.tick(i)
    assert (o.status, o.error) == ("ready", "refused") and site.keys()


def test_refused_request_ends_the_order(site):
    i = site.start()
    site.ca.hook = lambda m, p: refusal(site, "badCSR", 400) if p.startswith("/finalize") else None
    o = site.drive(i, "failed")
    assert (o.error, o.params["type"]) == ("refused", "badCSR") and site.settle(i).key_gone


@pytest.mark.parametrize("status", ["dns", "issuing"])
def test_another_ca_in_the_settings(site, status):
    i = site.start()
    site.drive(i, status)
    good = site.settings
    site.settings = replace(good, acme_directory="https://ca.example.net/directory")
    site.restart()
    o = site.tick(i)
    assert o.error == "other_ca" and o.status == ("failed" if status == "dns" else "issuing")
    site.settings = good
    site.restart()
    if status == "issuing":
        assert site.keys() and site.drive(i, "fetched")


@pytest.mark.parametrize("kind,status", [("rateLimited", 429), ("rateLimited", 403), ("unauthorized", 503)])
def test_what_may_pass_does_not_end_the_order(site, kind, status):
    i = site.start()
    site.ca.hook = lambda m, p: refusal(site, kind, status) if p == "/new-order" else None
    o = site.tick(i)
    assert (o.status, o.error, o.params["type"]) == ("new", "ca", kind)
    site.ca.hook = None
    assert site.drive(i, "fetched")


def test_refused_answer_is_repeated(site):
    """The CA did not take "you may look now": the page says so, and it is told again."""
    i = site.start()
    site.ca.hook = lambda m, p: refusal(site, "malformed", 400) if p.startswith("/challenge") else None
    o = site.drive(i, "checking")
    assert (o.error, o.params["type"], o.params["name"]) == ("refused", "malformed", "example.org")
    site.ca.hook = None
    begun = site.at
    assert site.drive(i, "issuing") and timedelta(minutes=10) <= site.at - begun <= timedelta(minutes=20)
    assert sum("challenge" in x for x in site.ca.calls) == 4


def test_only_untouched_challenges_are_answered(site):
    i = site.start()
    site.tick(i)
    site.ca.orders[0]["auths"][0]["status"] = "processing"
    real = site.ca.show_auth
    site.ca.show_auth = lambda order, n: {**real(order, n), "status": "pending"}
    site.tick(i)
    assert [x for x in site.ca.calls if "challenge" in x] == ["POST /challenge/0/1"]


@pytest.mark.parametrize("change,want", [({"challenges": []}, "no_dns01"), ({"status": "expired"}, "authorisation"),
                                         ({"status": "deactivated"}, "authorisation")])
def test_authorisation_that_leads_nowhere(site, change, want):
    i = site.start()
    real = site.ca.show_auth
    site.ca.show_auth = lambda order, n: {**real(order, n), **change}
    assert site.tick(i).error == want and site.get(i).status == "failed" and site.dns.calls == []


def test_woken_too_early(site):
    i = site.start()
    due = site.tick(i).next_at
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(next_at=None))
        conn.execute(acme_order.update().values(next_at=(site.at + timedelta(seconds=60)).replace(tzinfo=None)))
    o = site.tick(i)
    assert (o.status, o.next_at) == ("dns", due) and not any("challenge" in x for x in site.ca.calls)


def test_records_are_deleted_once_while_the_ca_is_busy(site):
    i = site.start()
    site.ca.orders.append({"n": 0, "status": "processing"})
    site.drive(i, "ready")
    count = len(site.dns.calls)
    waits = []
    for _ in range(3):
        before = site.at
        assert site.tick(i).error == "busy"
        waits.append(site.at - before)
    assert len(site.dns.calls) == count and waits == [timedelta(minutes=15)] * 3
    site.ca.orders[0]["status"] = "valid"
    o = site.tick(i)
    assert o.status == "issuing" and o.next_at - site.at == timedelta(minutes=1)          # starts over


def test_locked_account_key_waits_for_a_person(site):
    i = site.start()
    path = next(site.folder.glob("account-*.pem"))
    good = path.read_bytes()
    path.write_bytes(good.replace(b"M", b"N", 3))
    o = site.tick(i)
    assert o.running and (o.error, o.params["code"]) == ("key", "locked")
    path.write_bytes(good)
    assert site.drive(i, "fetched")
    j = site.start()
    path.unlink()
    o = site.tick(j)
    assert (o.status, o.error) == ("failed", "no_account")


def test_lost_order_key_fails(site):
    i = site.start()
    site.drive(i, "checking")
    next(site.folder.glob("order-*.pem")).unlink()
    o = site.drive(i, "failed")
    assert o.error == "no_key" and not any("finalize" in x for x in site.ca.calls)


def test_unreadable_answer_instead_of_the_certificate(site):
    i = site.start()
    site.drive(i, "issuing")
    real = site.ca.cert
    site.ca.cert = lambda order, payload: httpx.Response(200, text="-----BEGIN CERTIFICATE-----\nAAAA\n"
                                                         "-----END CERTIFICATE-----", headers={
                                                             "Content-Type": "application/pem-certificate-chain",
                                                             "Replay-Nonce": site.ca.nonce()})
    for _ in range(6):
        o = site.tick(i)
    assert (o.status, o.error, o.params) == ("issuing", "bad_certificate", {"problem": "cert_unreadable"})
    assert site.c.get(f"/orders/{i}").status_code == 200
    site.ca.cert = real
    assert site.drive(i, "fetched")


@pytest.mark.parametrize("what", ["key", "names"])
def test_wrong_certificate_is_not_taken(site, what):
    i = site.start()
    site.drive(i, "issuing")
    bad = {"key": pem(leaf())}
    if what == "names":
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        key = account.store(site.settings).order(str(i))
        csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
               .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.org")]), critical=False)
               .sign(key, hashes.SHA256()))
        assert csr.public_bytes(serialization.Encoding.DER)
        bad["names"] = site.ca.issue(csr)
    site.ca.orders[0]["pem"] = bad[what]
    o = site.drive(i, "failed")
    assert (o.error, o.params["problem"]) == ("bad_certificate", {"key": "key_mismatch", "names": "names"}[what])
    assert o.certificate is None and site.c.get(f"/orders/{i}").status_code == 200


def test_unexpected_error_does_not_stop_the_job(site, monkeypatch):
    i = site.start()
    monkeypatch.setattr(worker.Worker, "_advance", lambda self, o: 1 / 0)
    o = site.tick(i)
    assert o.running and o.error == "internal" and site.c.get(f"/orders/{i}").status_code == 200
    monkeypatch.undo()
    assert site.drive(i, "fetched")


def test_reused_authorisations_need_no_records(site):
    i = site.start()

    def ready(method, path):
        if path == "/new-order" and not site.ca.orders:
            return None
        for o in site.ca.orders:
            if o["status"] == "pending":
                o["status"] = "ready"
                for a in o["auths"]:
                    a["status"] = "valid"
    site.ca.hook = ready
    assert site.drive(i, "fetched") and not any(x.startswith("POST") for x in site.dns.calls)


# --- one at a time ------------------------------------------------------------------------------

def test_one_order_at_a_time(site):
    i = site.start()
    page = site.c.get("/orders").text
    assert "disabled" in page
    r = site.post("/orders/new", page="/orders")
    assert r.status_code == 409 and orders.start(site.engine, names=("a.example.org",), directory=DIRECTORY, store="x",
                                                 actor="x") is None
    with site.engine.connect() as conn:
        assert [o.id for o in orders.recent(conn)] == [i] and orders.running(conn).id == i


def test_two_containers_do_not_both_work(site):
    i = site.start()
    holder = runs.acquire(site.engine, name=LOCK)
    assert holder and runs.acquire(site.engine) is not None   # the switch has a lock of its own
    assert site.tick(i).status == "new"
    runs.release(site.engine, holder, name=LOCK)
    assert site.tick(i).status == "dns"


def test_lost_lock_ends_the_work(site):
    """Somebody else took over: nothing more is sent."""
    i = site.start()

    def hook(method, path):
        if path == "/new-order":
            with site.engine.begin() as conn:
                conn.exec_driver_sql("UPDATE run_lock SET holder = 'another' WHERE name = 'acme'")
    site.ca.hook = hook
    o = site.tick(i)
    assert o.order_url and o.records == () and site.dns.calls == []


def test_order_of_another_container(site):
    """Two containers on one database, each with its own /data: the order goes on only where
    its key is. Here the row is the other one's."""
    i = site.start()
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(store="0" * 32))
    calls = len(site.ca.calls)
    assert site.tick(i).status == "new" and len(site.ca.calls) == calls
    page = site.c.get(f"/orders/{i}").text
    assert 'id="order-elsewhere"' in page and 'id="order-end"' in page
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(records='[["_acme-challenge.example.org","abc"]]'))
    site.end(i)
    o = site.tick(i)                                          # stopped, but cleaned up only there
    assert o.status == "stopped" and not o.key_gone and o.records and site.dns.calls == []
    assert "_acme-challenge.example.org TXT abc" in site.c.get(f"/orders/{i}").text
    j = site.start()
    assert site.drive(j, "fetched") and 'id="order-elsewhere"' not in site.c.get(f"/orders/{j}").text
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(store="0" * 32))
    page = site.c.get(f"/orders/{j}").text
    assert 'id="order-elsewhere"' in page and 'id="order-upload"' not in page


def test_order_of_a_container_that_is_gone(site):
    """It does not hold up new orders for good."""
    main_ends_in(site, 40)
    i = site.start()
    site.tick(i)
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(store="0" * 32, next_at=site.at.replace(tzinfo=None)))
    site.at += timedelta(days=6, hours=23)
    assert automatic(site).running
    site.at += timedelta(hours=2)
    o = automatic(site)
    assert (o.id, o.status, o.error) == (i, "failed", "abandoned") and o.records and not o.key_gone
    assert site.start() == i + 1


def test_upload_of_a_container_that_is_gone(site):
    main_ends_in(site, 40)
    i = fetched(site)
    orders.save(site.engine, site.get(i), site.at, status="uploading", next_at=site.at)
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(store="0" * 32))
    site.at += timedelta(days=8)
    assert automatic(site).status == "fetched"


def test_overview_says_when_nobody_looks(site):
    site.c.get("/lang/en")
    i = site.start()
    assert "Nobody takes care" not in site.c.get("/").text
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(next_at=datetime(2026, 1, 1)))
    assert f"Nobody takes care of order {i}" in site.c.get("/").text
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(status="stopped", open_slot=None,
                                                records='[["_acme-challenge.a","b"]]'))
    assert f"TXT records of order {i} could not be deleted" in site.c.get("/").text


def test_name_of_the_key_folder(tmp_path):
    a, b = KeyStore(str(tmp_path / "a"), "s"), KeyStore(str(tmp_path / "b"), "s")
    for x in ("a", "b"):
        (tmp_path / x).mkdir()
    assert a.store_id() == KeyStore(str(tmp_path / "a"), "another").store_id() != b.store_id()
    (tmp_path / "a/acme/store").write_text("../nonsense")
    with pytest.raises(KeyStoreError) as exc:
        a.store_id()
    assert exc.value.code == "unreadable"


def test_older_view_of_a_row_is_not_written(site):
    i = site.start()
    old = site.get(i)
    orders.save(site.engine, old, site.at, tries=1)
    with pytest.raises(orders.Gone):
        orders.save(site.engine, old, site.at, tries=5)
    assert site.get(i).tries == 1


def test_process_that_ends_starts_nothing_new(site):
    i = site.start()
    site.ca.hook = lambda m, p: site.worker._stop.set() if p == "/new-order" else None
    o = site.tick(i)
    assert (o.status, o.error, o.records) == ("dns", None, ()) and site.dns.calls == []
    site.restart()
    assert site.drive(i, "fetched") and len(site.ca.orders) == 1


# --- stopping and cleaning up -------------------------------------------------------------------

@pytest.mark.parametrize("status", ["new", "dns", "checking", "issuing"])
def test_stop(site, status):
    i = site.start()
    if status != "new":
        site.drive(i, status)
    assert site.end(i).status_code == 303
    assert site.get(i).status == "stopped"
    calls = len(site.ca.calls)
    o = site.settle(i)
    assert o.key_gone and o.records == () and len(site.ca.calls) == calls
    assert site.dns.values(RECORD) == [] and site.keys() == []
    assert site.start() == i + 1


def test_stop_while_the_records_are_added(site):
    """The click comes between two calls: the job notices, and all records go again."""
    i = site.start()

    def hook(request):
        if request.method == "POST" and site.get(i).running:
            o = site.get(i)
            orders.end(site.engine, o, site.at, orders.STOPPED)
    site.dns.hook = hook
    site.worker.tick()
    o = site.settle(i)
    assert o.status == "stopped" and o.key_gone and site.dns.values(RECORD) == []


def test_stop_while_the_order_is_sent(site):
    """Nothing is added to the zone after the click."""
    i = site.start()
    site.ca.hook = lambda m, p: orders.end(site.engine, site.get(i), site.at,
                                           orders.STOPPED) and None if p == "/new-order" else None
    site.worker.tick()
    assert site.get(i).status == "stopped" and site.dns.calls == [] and site.settle(i).key_gone and site.keys() == []


def test_record_that_arrives_late_is_deleted_as_well(site):
    i = site.start()
    site.tick(i)
    late = site.get(i).records[0]
    site.end(i)
    o = site.tick(i)
    assert site.dns.values(RECORD) == [] and o.removals == 1 and o.next_at - site.at == timedelta(minutes=10)
    site.dns.put("example.org", "_acme-challenge", "TXT", f'"{late[1]}"')
    assert site.tick(i).key_gone and site.dns.values(RECORD) == []


def test_records_that_cannot_be_deleted_are_named(site):
    i = site.start()
    site.tick(i)
    site.end(i)
    site.dns.hook = lambda r: error(500, "INTERNAL_SERVER_ERROR") if r.method == "DELETE" else None
    o = site.settle(i)
    assert o.key_gone and o.records_left and site.keys() == []
    assert timedelta(days=7) < site.at - o.finished_at < timedelta(days=8)
    page = site.c.get(f"/orders/{i}").text
    assert 'id="order-records"' in page and all(v in page for _n, v in o.records)
    assert f"/orders/{i}" in site.c.get("/").text


def test_order_that_cannot_be_cleaned_does_not_block_the_next(site, monkeypatch):
    i = site.start()
    site.tick(i)
    site.end(i)
    monkeypatch.setattr(worker.Worker, "_remove_records", lambda self, o: 1 / 0)
    j = site.start()
    site.worker.tick()
    assert site.get(j).status == "dns" and site.get(i).next_at > site.at
    monkeypatch.undo()
    assert site.settle(i).key_gone


def test_lost_lock_while_cleaning_up_is_no_failure(site):
    i = site.start()
    site.tick(i)
    site.end(i)
    site.dns.hook = lambda r: site.worker._stop.set()
    before = site.get(i)
    site.tick(i)
    assert site.get(i) == before
    site.dns.hook = None
    site.restart()
    assert site.settle(i).key_gone


def test_key_that_cannot_be_deleted_is_never_given_up(site, monkeypatch):
    i = site.start()
    site.tick(i)
    site.end(i)

    def no(self, order):
        raise KeyStoreError("unwritable", order)
    monkeypatch.setattr(KeyStore, "delete_order", no)
    site.c.get("/lang/en")
    assert "could not be deleted" not in site.c.get("/").text
    while site.at < site.get(i).finished_at + timedelta(days=9):
        assert site.tick(i).next_at is not None
    assert site.get(i).records == () and site.dns.values(RECORD) == []         # these go all the same
    monkeypatch.setattr(orders, "now", lambda conn: site.at)
    site.at += timedelta(days=60)
    for page in ("/", f"/orders/{i}"):
        assert f"The key of order {i} could not be deleted" in site.c.get(page).text
    monkeypatch.undo()
    assert site.settle(i).key_gone and site.keys() == []


def test_records_given_up_do_not_give_up_the_key(site, monkeypatch):
    i = site.start()
    site.tick(i)
    site.end(i)
    monkeypatch.setattr(KeyStore, "delete_order", lambda self, order: 1 / 0)
    site.dns.hook = lambda r: error(500, "X")
    while site.at < site.get(i).finished_at + timedelta(days=9):
        assert site.tick(i).next_at is not None
    monkeypatch.undo()
    o = site.settle(i)
    assert o.key_gone and o.records_left and site.keys() == []


def test_click_on_an_old_page_throws_nothing_away(site):
    """"Stop" on a page loaded before the certificate arrived."""
    i = site.start()
    tok = token(site.c.get(f"/orders/{i}").text, f"/orders/{i}/end")
    site.drive(i, "fetched")
    for what in ("stop", "forget", ""):
        r = site.c.post(f"/orders/{i}/end", data={"csrf_token": tok, "what": what})
        assert r.status_code == 303 and site.get(i).status == "fetched"
    site.end(i)
    assert site.get(i).status == "discarded"
    before = site.settle(i)
    site.c.post(f"/orders/{i}/end", data={"csrf_token": tok, "what": "forget"})
    assert site.get(i) == before


def test_click_while_the_job_writes(site, monkeypatch):
    i = site.start()
    real, seen = orders.save, []

    def save(engine, order, at, **values):
        if not seen:
            seen.append(1)
            real(engine, order, at, tries=3)
        return real(engine, order, at, **values)
    monkeypatch.setattr(orders, "save", save)
    site.end(i)
    assert site.get(i).status == "stopped"


def test_cleaning_up_spares_the_records_of_the_next_order(site):
    """A CA may hand the same open authorisation to two orders: same name, same value."""
    i = site.start()
    site.tick(i)
    site.end(i)
    site.dns.hook = lambda r: error(500, "X") if r.method == "DELETE" else None
    site.tick(i)                                              # the first deletion fails
    site.dns.hook = None
    j = site.start()
    records = site.get(i).records
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().where(acme_order.c.id == j).values(
            records=json.dumps(records[:1]), next_at=datetime(2099, 1, 1)))
    site.tick(i)
    assert site.dns.values(RECORD) == [records[0][1]]


# --- by itself ----------------------------------------------------------------------------------

def automatic(site) -> orders.Order | None:
    site.worker._auto_at = None
    site.worker.tick()
    with site.engine.connect() as conn:
        return next(iter(orders.recent(conn, 1)), None)


def main_ends_in(site, days: float, names=("*.example.org", "example.org")) -> None:
    """NPM's main certificate, as seen from the test's clock."""
    left = (site.at - datetime.now(UTC)).total_seconds() / 86400 + days
    cert = site.npm.find_cert(26)
    cert["meta"]["certificate"] = pem(leaf(names, days_left=left))


def test_by_itself(site):
    main_ends_in(site, 20.5)
    assert automatic(site) is None
    main_ends_in(site, 19.9)
    o = automatic(site)
    assert (o.automatic, o.actor, o.status) == (True, "", "dns")
    assert automatic(site).id == o.id                        # one is running
    o = site.drive(o.id, "fetched")
    assert automatic(site).id == o.id                        # the successor waits for a click
    site.at += timedelta(days=5)
    assert automatic(site).id == o.id


OVERVIEW = {"accept-language": "en"}


def test_overview_says_that_no_order_is_possible(site):
    main_ends_in(site, 30)
    text = "cannot order a new one"
    assert text not in site.c.get("/", headers=OVERVIEW).text
    for gone in ("t" * 40, None):                            # another one, and none at all
        site.settings = replace(site.settings, acme_key_secret=gone)
        site.restart()
        main_ends_in(site, 15)
        assert text in site.c.get("/", headers=OVERVIEW).text
        main_ends_in(site, 30)
        assert text not in site.c.get("/", headers=OVERVIEW).text
    main_ends_in(site, 15)
    assert automatic(site) is None
    html = site.c.get("/", headers=OVERVIEW).text
    assert text in html and 'href="/orders/setup"' in html
    site.settings = replace(site.settings, acme_key_secret="s" * 40)
    site.restart()
    assert text not in site.c.get("/", headers=OVERVIEW).text and automatic(site) is not None


def test_result_without_its_key_does_not_hold_up_the_next_order(site):
    main_ends_in(site, 15)
    o = site.drive(automatic(site).id, "fetched")
    site.at += timedelta(days=3)
    assert automatic(site).id == o.id
    KeyStore(site.settings.data_dir, "s" * 40).delete_order(str(o.id))
    new = automatic(site)
    assert new.id == o.id + 1 and site.get(o.id).status == "discarded"


def test_result_of_a_container_that_is_gone(site):
    """Nobody here can say whether it comes back: the overview asks for a decision."""
    main_ends_in(site, 15)
    o = site.drive(automatic(site).id, "fetched")
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(store="f" * 32))
    assert automatic(site).id == o.id
    text = "lies in another container"
    assert text not in site.c.get("/", headers=OVERVIEW).text
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(finished_at=(site.at - timedelta(days=8)).replace(tzinfo=None)))
    assert automatic(site).id == o.id and text in site.c.get("/", headers=OVERVIEW).text
    site.end(o.id)
    assert automatic(site).id == o.id + 1


def test_clock_was_ahead(site):
    """An order that failed in "the future" must not hold up the next one until then."""
    real = site.at
    site.at += timedelta(days=400)
    main_ends_in(site, 15)
    site.ca.hook = lambda m, p: httpx.Response(403, json={"type": "urn:ietf:params:acme:error:unauthorized"},
                                               headers={"Replay-Nonce": site.ca.nonce()}) if p == "/new-order" else None
    first = automatic(site)
    assert first.status == "failed"
    site.ca.hook, site.at = None, real
    main_ends_in(site, 15)
    site.worker.tick()                                       # not `automatic`: the job finds out by itself
    assert site.get(first.id).finished_at == real
    site.at += timedelta(days=1, minutes=1)
    site.worker.tick()
    with site.engine.connect() as conn:
        assert orders.running(conn).id == first.id + 1


@pytest.mark.parametrize("step", ["dns", "checking", "issuing"])
def test_running_order_goes_on_after_the_clock_was_ahead(site, step):
    real = site.at
    site.at += timedelta(days=400)
    i = site.start()
    site.drive(i, step)
    site.at = real
    assert site.get(i).next_at > real + timedelta(days=399)
    automatic(site)
    o = site.drive(i, "fetched")
    assert site.at < real + timedelta(days=1) and max(o.started_at, o.finished_at) <= site.at


def test_long_look_is_no_clock_that_was_ahead(site, monkeypatch):
    """The calls of one look took six minutes: the CA still looks only after ACME_DNS_WAIT."""
    i, real = site.start(), site.worker._handle

    def slow(order_id):
        site.at += timedelta(minutes=6)
        real(order_id)
    monkeypatch.setattr(site.worker, "_handle", slow)
    automatic(site)
    o = site.get(i)
    assert o.status == "dns" and o.records_at == site.at and o.next_at - site.at == timedelta(seconds=120)


def test_looks_at_npm_only_once_an_hour(site, monkeypatch):
    loads = []
    monkeypatch.setattr(site.worker, "_load", lambda: loads.append(1) or worker.Inventory(True, False))
    site.worker._auto_at = None
    for minutes in (0, 1, 30, 58, 2, 1, 57, 3):
        site.at += timedelta(minutes=minutes)
        site.worker.tick()
    assert len(loads) == 3


def test_by_itself_not_with_a_successor_in_npm(site):
    """Bought and uploaded by hand, or an order's own upload: it only waits for the switch."""
    main_ends_in(site, 5)
    end = (site.at - datetime.now(UTC)).total_seconds() / 86400 + 60
    site.npm.cert(31, "next", pem(leaf(days_left=end)))
    assert automatic(site) is None
    site.npm.find_cert(31)["meta"]["certificate"] = pem(leaf(("example.org",), days_left=end))
    assert automatic(site).automatic                          # that one lacks a name


def test_by_itself_looks_once_an_hour(site):
    main_ends_in(site, 30)
    automatic(site)
    asked = len(site.npm.calls)
    site.worker.tick()
    assert len(site.npm.calls) == asked
    site.at += timedelta(hours=1)
    site.worker.tick()
    assert len(site.npm.calls) > asked


def test_by_itself_again_after_a_reissue(site):
    """The CA gave the old expiry again: no successor, another try three days later; the
    useless result goes then, with its key."""
    main_ends_in(site, 15)
    site.ca.days = 16
    first = site.drive(automatic(site).id, "fetched")
    assert automatic(site).id == first.id
    site.at += timedelta(days=2, hours=23)
    assert automatic(site).id == first.id
    site.at += timedelta(hours=2)
    second = automatic(site)
    assert second.id == first.id + 1 and second.running
    assert site.get(first.id).status == "discarded" and site.settle(first.id).key_gone


def test_by_itself_leaves_a_result_for_other_names_alone(site):
    main_ends_in(site, 15)
    first = site.drive(automatic(site).id, "fetched")
    site.settings = replace(site.settings, acme_names=(*site.settings.acme_names, "example.net"))
    site.restart()
    site.at += timedelta(days=4)
    assert automatic(site).id == first.id + 1 and site.get(first.id).status == "fetched"


def test_by_itself_again_a_day_after_a_failure(site):
    main_ends_in(site, 15)
    site.ca.hook = lambda m, p: httpx.Response(403, json={"type": "urn:ietf:params:acme:error:unauthorized"},
                                               headers={"Replay-Nonce": site.ca.nonce()}) if p == "/new-order" else None
    first = automatic(site)
    assert first.status == "failed"
    site.at += timedelta(hours=23)
    assert automatic(site).id == first.id
    site.at += timedelta(hours=2)
    assert automatic(site).id == first.id + 1


@pytest.mark.parametrize("env", [{"ACME_RENEW_DAYS": "0"}, {"ACME_NAMES": None}, {"ACME_DNS_PROVIDER": None}])
def test_not_by_itself(make, env):
    site = make(env)
    for days in (5, -1):
        main_ends_in(site, days)
        assert automatic(site) is None


def test_not_by_itself_for_another_certificate(site):
    main_ends_in(site, 5, names=("*.example.net",))
    assert automatic(site) is None
    main_ends_in(site, 5)
    site.npm.password = "changed"
    site.npm.revoke()
    assert automatic(site) is None


# --- pages --------------------------------------------------------------------------------------

def test_pages_need_sign_in_and_token(site):
    i = site.start()
    for path in ("/orders/new", f"/orders/{i}/end", f"/orders/{i}/upload"):
        assert site.c.post(path, data={"csrf_token": "x"}).status_code == 403
    for path in ("/orders/99", "/orders/0", "/orders/01", "/orders/x"):
        assert site.c.get(path).status_code == 404
    for path in ("/orders/99/end", "/orders/99/upload"):
        assert site.c.post(path, data={"csrf_token": "x"}).status_code == 403
    site.c.cookies.clear()
    for r in (site.c.get("/orders"), site.c.get(f"/orders/{i}"), site.c.post("/orders/new"),
              site.c.post(f"/orders/{i}/end"), site.c.post(f"/orders/{i}/upload")):
        assert r.headers["location"] == "/login"
    assert site.get(i).running


def test_page_says_what_is_missing(make):
    site = make({"ACME_KEY_SECRET": None, "ACME_DNS_PROVIDER": None, "ACME_NAMES": None})
    page = site.c.get("/orders").text
    assert all(x in page for x in ("ACME_KEY_SECRET", "ACME_DNS_PROVIDER", "ACME_NAMES")) and "/orders/new" not in page
    assert worker.missing(config.load({})) == ["directory", "secret", "dns", "names"]


def test_page_without_an_account(site):
    next(site.folder.glob("account-*.pem")).unlink()
    page = site.c.get("/orders").text
    assert 'href="/orders/setup"' in page and "/orders/new" not in page


def test_page_that_reloads_does_not_ask_npm(site):
    site.start()
    calls = len(site.npm.calls)
    assert 'http-equiv="refresh"' in site.c.get("/orders").text and len(site.npm.calls) == calls


def test_menu_only_with_a_ca(make):
    assert 'href="/orders"' not in make({"ACME_DIRECTORY": None}).c.get("/").text


def test_menu_with_a_ca(site):
    assert 'href="/orders"' in site.c.get("/").text


def test_pages_in_every_state(site):
    i = site.start()
    for lang in ("de", "en"):
        site.c.get(f"/lang/{lang}")
        for status in (*orders.RUNNING, "fetched", "uploading", "uploaded", "discarded", "failed", "stopped"):
            with site.engine.begin() as conn:
                conn.execute(acme_order.update().values(status=status, error=None))
            for path in ("/orders", f"/orders/{i}"):
                page = site.c.get(path)
                assert page.status_code == 200 and "order." not in page.text.replace("order.pem", ""), status


def fetched(site) -> int:
    i = site.start()
    site.drive(i, "fetched")
    return i


def test_into_npm_with_a_click(site):
    i = fetched(site)
    page = site.c.get(f"/orders/{i}", headers={"accept-language": "en"}).text
    assert 'id="order-upload"' in page and "upload-problems" not in page and "waits to be put" in site.c.get("/").text
    before = {c["id"] for c in site.npm.certs}
    r = site.post(f"/orders/{i}/upload", page=f"/orders/{i}", name="from the CA")
    o = site.get(i)
    assert o.status == "uploaded" and o.npm_cert_id not in before
    assert r.headers["location"] == f"/switch?from=26&to={o.npm_cert_id}&upload={o.cert_action_id}"
    sent = site.npm.find_cert(o.npm_cert_id)
    assert sent["nice_name"] == "from the CA"
    assert len(site.npm.keys) == 1 and "PRIVATE KEY" in site.npm.keys[0]
    at = site.at
    assert site.settle(i).key_gone and site.keys() == [] and site.at == at          # no SSH target: at once
    assert 'id="order-upload"' not in site.c.get(f"/orders/{i}").text


def test_second_click_uploads_nothing(site):
    i = fetched(site)
    tok = token(site.c.get(f"/orders/{i}").text, f"/orders/{i}/upload")
    count = len(site.npm.certs)
    for _ in range(2):
        r = site.c.post(f"/orders/{i}/upload", data={"csrf_token": tok, "name": ""})
    assert r.headers["location"] == f"/orders/{i}" and len(site.npm.certs) == count + 1
    site.settle(i)
    r = site.c.post(f"/orders/{i}/upload", data={"csrf_token": tok, "name": ""})
    assert r.headers["location"] == f"/orders/{i}" and len(site.npm.certs) == count + 1


def test_second_click_during_the_upload(site):
    """And a page that is the answer to a click reloads its own address, not the form's."""
    i = fetched(site)
    tok = token(site.c.get(f"/orders/{i}").text, f"/orders/{i}/upload")
    orders.save(site.engine, site.get(i), site.at, status="uploading", next_at=site.at + timedelta(minutes=5))
    r = site.c.post(f"/orders/{i}/upload", data={"csrf_token": tok, "name": ""})
    assert (r.status_code, r.headers["location"]) == (303, f"/orders/{i}")
    assert f'content="10;url=/orders/{i}"' in site.c.get(f"/orders/{i}").text
    site.tick(i)
    site.start()
    assert 'content="15;url=/orders"' in site.post("/orders/new", page="/orders").text


def test_failed_upload_keeps_the_certificate(site):
    i = fetched(site)
    from proxykeep.providers.npm import NpmClient
    mp = pytest.MonkeyPatch()
    mp.setattr(NpmClient, "upload_certificate", lambda *a, **k: 1 / 0)
    count = len(site.npm.certs)
    r = site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    mp.undo()
    assert r.status_code == 502 and 'id="order-upload"' in r.text
    assert site.settle(i).status == "fetched" and len(site.npm.certs) == count and site.keys()
    assert site.post(f"/orders/{i}/upload", page=f"/orders/{i}").status_code == 303


def test_upload_whose_process_ended(site):
    i = fetched(site)
    o = site.get(i)
    orders.save(site.engine, o, site.at, status="uploading", next_at=site.at + timedelta(minutes=5))
    assert site.c.post(f"/orders/{i}/upload", data={"csrf_token": token(
        site.c.get("/orders").text, "/orders/new")}).status_code == 403
    o = site.tick(i)
    assert o.status == "fetched" and o.next_at is None and o.certificate and site.keys()


def test_upload_that_outlived_its_time(site, monkeypatch):
    """The job took the row back to "fetched" meanwhile; the certificate is in NPM all the same."""
    i = fetched(site)
    real = upload.run

    def slow(*args, **kw):
        result = real(*args, **kw)
        site.at += timedelta(hours=2)
        site.worker.tick()
        assert site.get(i).status == "fetched"
        return result
    monkeypatch.setattr(upload, "run", slow)
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    assert site.get(i).status == "uploaded"


def test_certificate_that_is_in_npm_already(site, monkeypatch):
    """The process ended between NPM's answer and the note about it: not a second copy."""
    i = fetched(site)
    page = site.c.get(f"/orders/{i}").text

    def ended(*args, **kw):
        raise ZeroDivisionError
    monkeypatch.setattr(orders, "save", lambda e, o, at, _real=orders.save, **v:
                        ended() if v.get("status") == "uploaded" else _real(e, o, at, **v))
    with pytest.raises(ZeroDivisionError):
        site.c.post(f"/orders/{i}/upload", data={"csrf_token": token(page, f"/orders/{i}/upload"), "name": ""})
    monkeypatch.undo()
    count = len(site.npm.certs)
    assert site.tick(i).status == "fetched"
    r = site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    new = max(c["id"] for c in site.npm.certs)
    assert len(site.npm.certs) == count and site.get(i).npm_cert_id == new
    assert r.headers["location"] == f"/switch?from=26&to={new}" and site.settle(i).key_gone
    assert site.c.get(f"/orders/{i}").status_code == 200


def test_nothing_by_itself_during_an_upload(site):
    main_ends_in(site, 5)
    site.ca.days = 5
    i = fetched(site)
    orders.save(site.engine, site.get(i), site.at, status="uploading", next_at=site.at + timedelta(days=99))
    site.at += timedelta(days=4)
    assert automatic(site).id == i


def test_page_without_the_secret(site):
    i = fetched(site)
    site.settings = replace(site.settings, acme_key_secret=None)
    site.restart()
    page = site.c.get(f"/orders/{i}")
    assert page.status_code == 200 and "ACME_KEY_SECRET" in page.text


def test_chain_without_a_root_is_said_before_the_click(make):
    site = make(trust=certcheck.TrustStore((), 0, 0))
    site.c.get("/lang/en")
    i = fetched(site)
    page = site.c.get(f"/orders/{i}").text
    assert "cannot go into NPM like this yet" in page and "was not uploaded" not in page
    r = site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    assert r.status_code == 400 and "was not uploaded" in r.text and site.get(i).status == "fetched"


@pytest.mark.parametrize("days", [20, 0])
def test_reissue_is_marked(make, days):
    site = make({"ACME_RENEW_DAYS": str(days)})
    site.c.get("/lang/en")
    main_ends_in(site, 60)
    site.ca.days = 61
    page = site.c.get(f"/orders/{fetched(site)}").text
    assert 'id="order-shorter"' in page and 'id="order-upload"' in page
    assert ("next automatic order" in page) is (days > 0)
    main_ends_in(site, 30)
    assert 'id="order-shorter"' not in site.c.get("/orders/1").text


def test_discard(site):
    i = fetched(site)
    site.end(i)
    assert site.get(i).status == "discarded" and site.settle(i).key_gone and site.keys() == []


@pytest.fixture
def with_target(make, tmp_path):
    from test_push_web import asyncssh
    key = tmp_path / "ssh_key"
    key.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    key.chmod(0o600)
    sent = []

    def push(target, client_key, payload):
        sent.append(payload.reveal())
        sha = certs.info(certs.load_all(payload.reveal())[0]).sha256.replace(":", "").lower()
        return sshpush.Outcome(sshpush.GREEN, "ok", f"ok {sha}", 0, sha256=sha)
    site = make({"SSH_KEY_FILE": str(key)}, push=push)
    host_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().split()
    site.target = sshtargets.add(site.engine, sshtargets.Checked(
        name="box", host="192.0.2.20", port=22, username="deploy"), " ".join(host_key[:2]), True)
    site.sent = sent
    return site


def test_to_ssh_targets_and_again_while_the_key_is_kept(with_target):
    site = with_target
    i = fetched(site)
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}", **{"name": "", f"ssh_{site.target}": "1"})
    o = site.tick(i)
    assert o.status == "uploaded" and not o.key_gone and len(site.sent) == 1 and "PRIVATE KEY" in site.sent[0]
    page = site.c.get(f"/orders/{i}").text
    assert 'id="order-upload"' in page and 'id="push-summary"' in page and 'id="order-end"' in page
    count = len(site.npm.certs)
    r = site.post(f"/orders/{i}/upload", page=f"/orders/{i}", **{f"ssh_{site.target}": "1"})
    assert r.headers["location"].startswith("/pushes/") and len(site.sent) == 2 and len(site.npm.certs) == count
    assert site.post(f"/orders/{i}/upload", page=f"/orders/{i}").status_code == 400       # nothing ticked
    with site.engine.connect() as conn:
        assert all(p.cert_action_id == o.cert_action_id for p in sshdeliver.recent(conn))
    assert site.keys() and o.key_until - site.at > timedelta(days=6)
    assert site.settle(i).key_gone and site.keys() == [] and site.at >= o.key_until


def test_cleaning_given_up_while_the_key_is_kept(with_target):
    """The records stay for good, the key still goes when its time is over."""
    site = with_target
    i = fetched(site)
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(records=json.dumps([[RECORD, "a" * 43]]),
                                                finished_at=(site.at - timedelta(days=8)).replace(tzinfo=None)))
    site.dns.hook = lambda r: error(500, "X")
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    o = site.tick(i)
    assert o.next_at == o.key_until and not o.key_gone and site.keys()
    o = site.settle(i)
    assert o.key_gone and o.records_left and site.keys() == []


def test_records_that_stay_do_not_keep_the_key_longer(with_target, monkeypatch):
    site = with_target
    site.c.get("/lang/en")
    i = fetched(site)
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(records=json.dumps([[RECORD, "a" * 43]])))
    site.dns.hook = lambda r: error(500, "X")
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    until = site.get(i).key_until
    monkeypatch.setattr(orders, "now", lambda conn: site.at)
    while not site.get(i).key_gone:
        assert site.at <= until and "The key of order" not in site.c.get("/").text
        if site.get(i).next_at == until:                      # just due, and the job has not looked yet
            site.at = until + timedelta(seconds=10)
            assert site.get(i).tries >= 5 and "The key of order" not in site.c.get("/").text
            site.at = until
        site.tick(i)
    assert site.at == until and site.keys() == []


def test_row_says_at_once_that_the_key_is_gone(site):
    i = fetched(site)
    with site.engine.begin() as conn:
        conn.execute(acme_order.update().values(removals=0, records=json.dumps([[RECORD, "a" * 43]])))
    site.end(i)
    o = site.tick(i)
    assert o.removals == 1 and o.next_at is not None and o.key_gone and site.keys() == []


def test_key_is_not_kept_for_targets_without_an_ssh_key(with_target):
    site = with_target
    i = fetched(site)
    Path(site.settings.ssh_key_file).unlink()
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    site.worker.tick()
    assert site.get(i).key_gone and site.keys() == []


def test_key_deleted_at_once_on_request(with_target):
    site = with_target
    i = fetched(site)
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    site.tick(i)
    assert site.keys()
    site.end(i)
    site.worker.tick()
    assert site.get(i).status == "uploaded" and site.get(i).key_gone and site.keys() == []


def test_no_key_in_database_or_pages(site):
    i = fetched(site)
    key = account.store(site.settings).order(str(i))
    from proxykeep.acme.keystore import key_pem
    line = key_pem(key).reveal().splitlines()[5]
    pages = "".join(site.c.get(p).text for p in ("/orders", f"/orders/{i}", "/"))
    r = site.post(f"/orders/{i}/upload", page=f"/orders/{i}")
    pages += r.text + site.c.get("/runs").text
    with site.engine.connect() as conn:
        rows = [conn.execute(select(t)).all() for t in (acme_order, cert_action)]
    assert line not in pages + str(rows) and "PRIVATE KEY" not in pages + str(rows)


# --- the thread ---------------------------------------------------------------------------------

def test_thread_works_and_stops(site):
    import time
    site.worker.start()
    try:
        i = site.start()
        until = time.monotonic() + 10
        while site.get(i).status != "dns" and time.monotonic() < until:
            time.sleep(0.05)
        assert site.get(i).status == "dns"
    finally:
        site.worker.stop()
    assert not site.worker._thread.is_alive()


def test_thread_survives_errors(site, monkeypatch):
    import time
    calls = []

    def tick(self):
        calls.append(1)
        self.wake()
        raise RuntimeError("the database is away")
    monkeypatch.setattr(worker.Worker, "tick", tick)
    monkeypatch.setattr(worker, "TICK", 0.01)
    site.worker.start()
    until = time.monotonic() + 10
    while len(calls) < 3 and time.monotonic() < until:
        time.sleep(0.01)
    site.worker.stop()
    assert len(calls) >= 3


def test_no_provider_for_cleaning_up(site):
    i = site.start()
    site.tick(i)
    site.end(i)
    mp = pytest.MonkeyPatch()
    mp.setattr(txt, "open_provider", lambda *a, **k: None)
    o = site.tick(i)
    mp.undo()
    assert o.records and o.tries == 1 and site.settle(i).key_gone
