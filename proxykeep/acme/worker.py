# SPDX-License-Identifier: GPL-3.0-or-later
"""The background job for ACME orders (stage 4c): one thread in the application, one row of
work at a time, under a lock in the database so that two containers do not both work.

Nothing waits inside a step. `_advance` asks the CA for its state of the order and does the
one thing that comes next; the row says when to look again. Everything that must not be done
twice, or must be undone, is written down before it is done: the TXT records before they are
added, the key before the order is sent. So the process may end anywhere.

- pending: add the TXT records, wait ACME_DNS_WAIT, tell the CA to look, ask until it has.
- ready: hand in the request. A `serverInternal` means that the CA still works on another
  order (measured), so later again, not a failure. After a lost answer the CA's state decides:
  still `ready` means it never arrived.
- processing: ask, from every minute to every quarter of an hour, for up to three days (25
  minutes to hours were measured).
- valid: fetch the chain and check that it belongs to our key and names.

What the CA refuses in its own words ends the order. Everything else – no answer, a wrong API
key, a locked account key – is tried again until the order is too old, and the page shows why.
Once the request is handed in, a certificate may be on its way: from then on only the CA's
verdict on the order itself ends it and with it the key, or a week without a result (two if the
CA cannot be asked), counted from the request.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta

import httpx
from sqlalchemy import Engine

from proxykeep import certcheck, certs, runs, upload
from proxykeep.acme import account, client, keystore, orders, rollout
from proxykeep.acme.client import AcmeClient, AcmeError
from proxykeep.acme.keystore import KeyStoreError
from proxykeep.acme.orders import Gone, LockLost, Order
from proxykeep.config import Settings
from proxykeep.inventory import CertView, Inventory, to_renew
from proxykeep.providers import RATE_LIMITED, txt
from proxykeep.providers.txt import TxtError

log = logging.getLogger("proxykeep.acme")

LOCK = "acme"
TICK = 15.0                                 # seconds between two looks at the table
AUTO_EVERY = timedelta(hours=1)             # how often the main certificate's expiry is looked at
MAX_AGE = timedelta(days=3)                 # an order that does not get as far as the request by then ends
MAX_AGE_ISSUING = timedelta(days=7)         # ... that the CA keeps `ready`; and how long it may issue
MAX_AGE_SILENT = timedelta(days=14)         # ... if the CA could not say how far it is ...
PAUSED = timedelta(hours=2)                 # longer than any wait between two looks: nobody was here
SILENT_TRIES = 100                          # ... in so many looks in a row (a day): not after a long sleep
ABANDONED = timedelta(days=7)               # so long overdue: the container with the key is gone
ANSWER_AGAIN = timedelta(minutes=10)        # a challenge still untouched: tell the CA once more
BY_HAND = timedelta(days=1)                 # a person who put the certificate into NPM may still switch
HANDED_IN = (orders.READY, orders.ISSUING)
RETRY_MAX = timedelta(minutes=15)
BUSY = timedelta(minutes=15)
CHECK_FIRST, ISSUE_FIRST = timedelta(seconds=10), timedelta(minutes=1)
SECOND_REMOVAL = timedelta(minutes=10)      # a late "add" may land after the first deletion
CLEAN_MAX = timedelta(hours=6)
CLEAN_AGE = timedelta(days=7)               # then nobody tries any more; the page says so
STEPS = 12                                  # steps of one order in a row


class Failed(Exception):
    """The order ends here, or waits if the request may be with the CA already: an error key
    (`order.err.<key>`) and its parameters."""

    def __init__(self, key: str, **params):
        self.key, self.params = key, params
        super().__init__(key)


class Final(Failed):
    """The order ends in any case."""


def missing(settings: Settings) -> list[str]:
    """What an order still needs, as keys `order.need.<key>`. Looks at settings and files only."""
    need = []
    if not settings.acme_directory:
        need.append("directory")
    if not settings.acme_key_secret:
        need.append("secret")
    if settings.acme_configured:
        try:
            if not account.ready(settings):
                need.append("account")
        except KeyStoreError as exc:
            need.append("account" if exc.code == keystore.MISSING else "account_key")
    if settings.acme_dns_provider == "none":
        need.append("dns")
    if not settings.acme_names:
        need.append("names")
    return need


def ends_soon(s: Settings, inv: Inventory, at: datetime) -> CertView | None:
    """The certificate to renew, if it ends within ACME_RENEW_DAYS."""
    main = to_renew(inv, s.acme_names)
    return main if main is not None and main.not_after - at <= timedelta(days=s.acme_renew_days) else None


def successor_there(s: Settings, inv: Inventory, fetched: list[Order], main: CertView, at: datetime) -> bool:
    """A successor waits for a click or, in NPM, for the switch. One that has proxy hosts already
    and ends soon itself (the hosts on `main` were left behind) is none."""
    there = [o.not_after for o in fetched if set(o.names) >= set(s.acme_names)]
    there += [c.not_after for c in inv.certs.values()
              if c.info is not None and set(c.info.names) >= set(s.acme_names)
              and not (c.hosts and c.not_after - at <= timedelta(days=s.acme_renew_days))]
    return any(orders.is_successor(end, main.not_after, at) for end in there)


def _refused(exc: AcmeError) -> bool:
    """The CA said no in its own words and will say so again; anything else may pass."""
    return (exc.problem is not None and bool(exc.type) and exc.kind != RATE_LIMITED
            and exc.status is not None and 400 <= exc.status < 500
            and exc.type not in (client.BAD_NONCE, client.SERVER_INTERNAL, client.NOT_READY))


def _too_long(o: Order, age: timedelta) -> Final:
    params = {**o.params, "hours": int(age.total_seconds() // 3600)}
    if o.error is not None:                           # the page says what it was waiting for
        params["last"] = o.error
    return Final("too_long", **params)


def _words(problem: client.Problem | None) -> dict:
    return {"type": problem.type or "?", "detail": problem.detail} if problem else {"type": "?", "detail": ""}


@contextmanager
def standstill(engine: Engine) -> Iterator[None]:
    """No step of any order while this is held; raises OrderRunning if one is under way, JobBusy
    if the job does something else. An order started meanwhile waits for the end of it."""
    def refuse_running() -> None:
        with engine.connect() as conn:
            if orders.running(conn) is not None:
                raise account.OrderRunning
    refuse_running()
    holder = runs.acquire(engine, name=LOCK)
    if holder is None:
        raise account.JobBusy
    try:
        refuse_running()                                   # one placed just before the lock was ours
        yield
    finally:
        runs.release(engine, holder, name=LOCK)


class Worker:
    def __init__(self, settings: Settings, engine: Engine, *, trust: certcheck.TrustStore,
                 load: Callable[[], Inventory], acme_transport: httpx.BaseTransport | None = None,
                 txt_transport: httpx.BaseTransport | None = None, clock: Callable[[], datetime] | None = None,
                 tools: rollout.Tools | None = None):
        self._settings, self._engine, self._trust, self._load = settings, engine, trust, load
        self._acme_transport, self._txt_transport, self._clock = acme_transport, txt_transport, clock
        self._roller = rollout.Roller(settings, engine, tools, trust=trust, load=load, now=self.now, beat=self._beat,
                                      alive=self._alive) if tools is not None else None
        self._wake, self._stop = threading.Event(), threading.Event()
        self._thread: threading.Thread | None = None
        self._auto_at: datetime | None = None
        self._last: datetime | None = None        # the last look, to notice a clock that was set back
        self._holder: str | None = None
        self._store_id: str | None = None
        self._paused = False                      # this step is the first after a long sleep
        self._ca_state: str | None = None         # what the CA said about the order in this step

    # --- the thread ----------------------------------------------------------------------

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="proxykeep-acme", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Ends after the call that is running now; what is left goes on after the next start."""
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def wake(self) -> None:
        """Somebody ordered or stopped something: do not wait for the next look."""
        self._wake.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the database may be away; the next look is soon
                log.exception("the background job for ACME orders failed; it goes on")
            self._wake.wait(TICK)

    def now(self) -> datetime:
        if self._clock is not None:
            return self._clock()
        with self._engine.connect() as conn:
            return orders.now(conn)

    def tick(self) -> None:
        """Everything that is due now."""
        at = self.now()
        with self._engine.connect() as conn:
            due = orders.due(conn, at)
            rolls = rollout.due(conn, at) if self._roller is not None else []
        ids = [order_id for order_id, store in due if store == self._store()]
        rolls = [order_id for order_id, store in rolls if store == self._store()]
        back = self._last is not None and at < self._last - orders.CLOCK_SLACK       # the clock was set back
        if not back:
            self._last = at
        auto = self._auto_at is None or at >= self._auto_at or back
        if not ids and not rolls and not auto:
            return
        self._holder = runs.acquire(self._engine, name=LOCK)
        if self._holder is None:                    # another container works
            return
        try:
            if auto:                                # first: what is written below is newer than `at`
                orders.mend_clock(self._engine, at)
                self._last = at
            for order_id in ids:
                self._handle(order_id)
            if auto or self._auto_at is None:       # None: a certificate arrived just now
                self._auto_at = at + AUTO_EVERY
                self._abandoned(at)
                started = self._automatic(at)
                if started is not None:
                    self._handle(started)
                if self._roller is not None:
                    with self._engine.connect() as conn:
                        rolls = [i for i, store in rollout.due(conn, self.now()) if store == self._store()]
            for order_id in rolls:
                self._roller.work(order_id)
        except LockLost:
            if not self._stop.is_set():
                log.warning("the lock for ACME orders was lost (a call took too long)")
        finally:
            runs.release(self._engine, self._holder, name=LOCK)

    def _store(self) -> str:
        if self._store_id is None:
            self._store_id = account.store(self._settings).store_id()
        return self._store_id

    def _beat(self) -> None:
        """Before every call that leaves the process: each of them ends well within the time
        after which the lock counts as abandoned."""
        if self._stop.is_set() or not runs.heartbeat(self._engine, self._holder or "", name=LOCK):
            raise LockLost

    def _alive(self) -> None:
        """Renew the lock inside work that must not be cut off; `_beat` notices afterwards."""
        try:
            runs.heartbeat(self._engine, self._holder or "", name=LOCK)
        except Exception as exc:  # noqa: BLE001 - the switch or push that is under way comes first
            log.warning("could not renew the lock for ACME orders (%s)", type(exc).__name__)

    def _handle(self, order_id: int) -> None:
        for _ in range(STEPS):
            at = self.now()
            with self._engine.connect() as conn:
                o = orders.get(conn, order_id)
            if o is None or o.next_at is None or o.next_at > at:
                return
            self._beat()
            try:
                if o.running:
                    self._step(o, at)
                elif o.status == orders.UPLOADING:  # the process that uploaded it ended
                    orders.save(self._engine, o, at, status=orders.FETCHED, next_at=at)
                else:
                    self._clean(o, at)
            except Gone:                            # a click in between: look at the row again
                continue

    # --- one step of a running order ------------------------------------------------------

    def _step(self, o: Order, at: datetime) -> None:
        if o.status not in HANDED_IN and at - o.started_at > MAX_AGE:
            self._fail(o.id, _too_long(o, MAX_AGE))
            return
        self._ca_state = None
        self._paused = at - o.updated_at > PAUSED
        self._try(o)
        o = self._fresh(o.id)
        # the certificate may lie there ready: only the CA's own "not yet" ends the wait after a
        # week, not a look that failed. The time runs from the last time the request was sent.
        age = MAX_AGE_ISSUING if self._ca_state == client.PROCESSING else MAX_AGE_SILENT
        if (o.status in HANDED_IN and at - (o.handed_in_at or o.started_at) > age
                and (self._ca_state == client.PROCESSING or o.tries >= SILENT_TRIES)):
            self._fail(o.id, _too_long(o, age))

    def _try(self, o: Order) -> None:
        try:
            self._advance(o)
        except Failed as exc:
            self._fail_or_wait(o.id, exc)
        except AcmeError as exc:
            if _refused(exc):
                self._fail_or_wait(o.id, Failed("refused", **_words(exc.problem)))
            elif exc.type == client.SERVER_INTERNAL:
                self._later(o.id, "busy", _words(exc.problem), at_least=BUSY)
            else:
                params = {"kind": exc.kind, "status": exc.status or ""}
                if exc.problem is not None:
                    params |= _words(exc.problem)
                self._later(o.id, "ca", params, at_least=timedelta(seconds=exc.retry_after or 0))
        except TxtError as exc:
            self._later(o.id, "dns", {"kind": exc.kind, "status": exc.status or "", "code": exc.code or ""})
        except KeyStoreError as exc:
            self._later(o.id, "key", {"code": exc.code})
        except (Gone, LockLost):
            raise
        except Exception:  # noqa: BLE001 - never the key in a message: tracebacks hold no values
            log.exception("order %d: unexpected error", o.id)
            self._later(o.id, "internal", {})

    def _fresh(self, order_id: int) -> Order:
        with self._engine.connect() as conn:
            o = orders.get(conn, order_id)
        if o is None or not o.running:
            raise Gone(f"order {order_id} has ended")
        return o

    def _fail_or_wait(self, order_id: int, exc: Failed) -> None:
        """A changed setting or a refused question must not cost a certificate that is being
        issued: its key stays, and the order goes on when the reason is gone."""
        if isinstance(exc, Final) or self._fresh(order_id).status not in HANDED_IN:
            self._fail(order_id, exc)
        else:
            self._later(order_id, exc.key, exc.params)

    def _fail(self, order_id: int, exc: Failed) -> None:
        o = self._fresh(order_id)
        orders.end(self._engine, o, self.now(), orders.FAILED, error=exc.key, params=exc.params)
        log.warning("ACME order %d failed: %s %s", o.id, exc.key, exc.params)

    def _later(self, order_id: int, key: str, params: dict, at_least: timedelta = timedelta()) -> None:
        o, at = self._fresh(order_id), self.now()
        tries = o.tries if o.error is not None and not self._paused else 0       # failed looks in a row
        wait = max(at_least, min(RETRY_MAX, timedelta(minutes=2 ** min(tries, 10))))
        orders.save(self._engine, o, at, error=key, params=params, tries=tries + 1, next_at=at + wait)
        log.warning("ACME order %d: %s %s; next try in %d s", o.id, key, params, wait.total_seconds())

    def _good(self, o: Order, **values) -> Order:
        """Progress: the last error is over."""
        return orders.save(self._engine, o, self.now(), **{"error": None, "params": {}, **values})

    def _poll(self, o: Order, status: str, first: timedelta, hint: int | None) -> None:
        """Look again, less and less often; `hint` is the CA's own wish."""
        tries = o.tries if o.status == status and o.error is None else 0
        wait = max(min(RETRY_MAX, first * 2 ** min(tries, 10)), min(RETRY_MAX, timedelta(seconds=hint or 0)))
        self._good(o, status=status, tries=tries + 1, next_at=self.now() + wait)

    def _advance(self, o: Order) -> None:
        if o.directory != self._settings.acme_directory:
            raise Failed("other_ca")
        keys = account.store(self._settings)
        try:
            key = keys.account(o.directory)
        except KeyStoreError as exc:
            if exc.code == keystore.MISSING:
                raise Failed("no_account") from None
            raise
        url = keys.account_url(o.directory, key)
        with account.open_client(self._settings, key, url, transport=self._acme_transport) as ca:
            self._beat()
            if url is None:
                found = ca.find_account()
                if found is None:
                    raise Failed("no_account")
                keys.save_account_url(o.directory, key, found.url)
                self._beat()
            if o.order_url is None:
                self._order_key(keys, o, create=True)
                order = ca.new_order(o.names)
                o = self._good(o, order_url=order.url, status=orders.DNS, tries=0)
                log.info("ACME order %d for %s placed", o.id, ", ".join(o.names))
            else:
                order = ca.order(o.order_url)
            self._ca_state = order.status
            if order.status == client.PENDING:
                self._authorise(ca, o, order)
            elif order.status == client.READY:
                if self.now() - o.started_at > MAX_AGE_ISSUING:   # it has no request, so nothing is lost
                    raise _too_long(o, MAX_AGE_ISSUING)
                self._finalise(ca, keys, o, order)
            elif order.status == client.PROCESSING:
                self._poll(o, orders.ISSUING, ISSUE_FIRST, order.retry_after)
            elif order.status == client.VALID:
                self._fetch(ca, keys, o, order)
            else:
                raise Final("invalid", **self._why_invalid(ca, order))

    @staticmethod
    def _order_key(keys: keystore.KeyStore, o: Order, *, create: bool = False):
        try:
            return keys.order(str(o.id))
        except KeyStoreError as exc:
            if exc.code != keystore.MISSING:
                raise
            if not create:
                raise Final("no_key") from None
            return keys.create_order(str(o.id))

    def _why_invalid(self, ca: AcmeClient, order: client.Order) -> dict:
        """The reason stands at the order or, for a name that was not proved, at its challenge."""
        for url in order.authorisations:
            self._beat()
            auth = ca.authorisation(url)
            if auth.dns is not None and auth.dns.problem is not None:
                return {**_words(auth.dns.problem), "name": auth.name}
        return _words(order.problem)

    def _authorise(self, ca: AcmeClient, o: Order, order: client.Order) -> None:
        auths = []
        for url in order.authorisations:
            self._beat()
            auths.append(ca.authorisation(url))
        ours = {n.removeprefix("*.") for n in o.names}
        for a in auths:
            if a.name not in ours:                    # its record would go into our zone
                raise Failed("strange", name=a.name[:253])
            if a.status not in (client.PENDING, client.VALID) or (a.dns and a.dns.status == client.INVALID):
                raise Failed("authorisation", name=a.name, **_words(a.dns.problem if a.dns else None))
        todo = [a for a in auths if a.status == client.PENDING]
        if not todo:                                  # all proved, the order just does not say so yet
            self._poll(o, orders.CHECKING, CHECK_FIRST, order.retry_after)
            return
        if any(a.dns is None for a in todo):
            raise Failed("no_dns01")
        records = {(client.dns_name(a.name), ca.dns_value(a.dns)) for a in todo}
        if o.records_at is None or not records <= set(o.records):
            self._add_records(o, records)
        elif o.answered_at is None:
            due = o.records_at + timedelta(seconds=self._settings.acme_dns_wait)
            if self.now() < due:                      # woken up too early
                self._good(o, next_at=due)
                return
            refused = None
            for a in todo:
                if a.dns.status == client.PENDING:
                    self._beat()
                    refused = self._answer(ca, a) or refused
            self._good(o, answered_at=self.now(), status=orders.CHECKING, tries=0, next_at=self.now() + CHECK_FIRST,
                       **({"error": "refused", "params": refused} if refused else {}))
        elif self.now() - o.answered_at >= ANSWER_AGAIN and any(a.dns.status == client.PENDING for a in todo):
            self._good(o, answered_at=None, next_at=self.now())            # it does not know that it may look
        else:
            self._poll(o, orders.CHECKING, CHECK_FIRST, max((a.retry_after or 0 for a in todo), default=0))

    @staticmethod
    def _answer(ca: AcmeClient, a: client.Authorisation) -> dict | None:
        """The CA's words if it did not take the answer."""
        try:
            ca.answer(a.dns)
            return None
        except AcmeError as exc:
            # "not pending any more" after a lost answer looks like any other refusal; the state
            # of the order, asked for next, tells what is true
            if not _refused(exc):
                raise
            log.info("the CA did not take the answer for %s (%s)", a.name, exc.type)
            return {**_words(exc.problem), "name": a.name}

    def _add_records(self, o: Order, records: set[tuple[str, str]]) -> None:
        provider = txt.open_provider(self._settings, transport=self._txt_transport)
        if provider is None:
            raise Failed("no_dns")
        # written down before they are added: whatever happens now, somebody deletes them. No
        # progress yet, so an error of the last try stays until they are there
        o = orders.save(self._engine, o, self.now(), status=orders.DNS, records_at=None, answered_at=None,
                        records=tuple(sorted({*o.records, *records})), removals=0)
        with provider:
            for name, value in sorted(records):
                self._beat()
                provider.add(name, value)
        at = self.now()
        self._good(o, records_at=at, tries=0, next_at=at + timedelta(seconds=self._settings.acme_dns_wait))
        log.info("ACME order %d: %d TXT record(s) set, waiting %d s", o.id, len(records), self._settings.acme_dns_wait)

    def _finalise(self, ca: AcmeClient, keys: keystore.KeyStore, o: Order, order: client.Order) -> None:
        if o.status != orders.READY:
            o = self._good(o, status=orders.READY)
        if o.records and not o.removals:              # the CA has looked; a problem here can wait
            try:
                self._remove_records(o)
                o = self._good(o, removals=1)
            except TxtError as exc:
                log.warning("ACME order %d: TXT records not deleted yet (%s)", o.id, exc)
        csr = keystore.csr_der(self._order_key(keys, o), o.names)
        self._beat()
        o = orders.save(self._engine, o, self.now(), handed_in_at=self.now())
        try:
            done = ca.finalize(order, csr)
        except AcmeError as exc:
            if _refused(exc):                         # nothing is being issued then
                raise Final("refused", **_words(exc.problem)) from None
            raise
        log.info("ACME order %d handed in, the CA is issuing", o.id)
        if done.status == client.VALID:
            self._good(o, status=orders.ISSUING, tries=0, next_at=self.now())
        else:
            self._poll(o, orders.ISSUING, ISSUE_FIRST, done.retry_after)

    def _fetch(self, ca: AcmeClient, keys: keystore.KeyStore, o: Order, order: client.Order) -> None:
        key = keystore.key_pem(self._order_key(keys, o))
        self._beat()
        chain = ca.certificate(order)
        checked = upload.check("", chain, "", key, self._trust)
        if checked.info is None:
            raise Failed("bad_certificate", problem="cert_unreadable")
        # other problems (a chain that ends nowhere) are shown before the upload: the certificate
        # is paid for and stays
        if any(p.key == "key_mismatch" for p in checked.problems):
            raise Final("bad_certificate", problem="key_mismatch")
        if len(chain) > orders.MAX_CERTIFICATE or not {n.lower() for n in checked.info.names} >= set(o.names):
            raise Final("bad_certificate", problem="names")
        orders.end(self._engine, o, self.now(), orders.FETCHED, certificate=chain, sha256=checked.info.sha256,
                   not_after=checked.info.not_after, error=None, params={})
        if self._settings.acme_rollout:
            self._auto_at = None                      # is it a successor? then on with it now
        log.info("ACME order %d: certificate fetched, valid until %s", o.id, certs.info(checked.leaf).not_after)

    # --- after the order ------------------------------------------------------------------

    def _remove_records(self, o: Order) -> None:
        """Delete the order's TXT records, except those the running order needs as well (the CA
        may give two orders the same open authorisation)."""
        with self._engine.connect() as conn:
            other = orders.running(conn)
        spare = set(other.records) if other is not None and other.id != o.id else set()
        provider = txt.open_provider(self._settings, transport=self._txt_transport)
        if provider is None:
            raise TxtError("dns", txt.NO_ZONE)
        with provider:
            for name, value in o.records:
                if (name, value) not in spare:
                    self._beat()
                    provider.remove(name, value)

    def _clean(self, o: Order, at: datetime) -> None:
        """Key and TXT records of an order that ended, until nothing is left. A problem with one
        does not hold up the other."""
        key_gone, given_up, problems = False, False, []
        values: dict = {}
        if o.status != orders.FETCHED and (o.key_until is None or o.key_until <= at):
            try:
                account.store(self._settings).delete_order(str(o.id))
                key_gone = True
            except Exception as exc:  # noqa: BLE001 - one row that cannot be cleaned must not block the others
                problems.append(exc)
        if o.records:
            try:
                self._remove_records(o)
                values = {"removals": 1} if o.removals < 1 else {"records": ()}
            except LockLost:
                raise
            except Exception as exc:  # noqa: BLE001 - as above
                given_up = (isinstance(exc, TxtError) and not problems
                            and at - (o.finished_at or o.started_at) > CLEAN_AGE)
                problems.append(exc)
        for exc in problems:
            if not isinstance(exc, (TxtError, KeyStoreError)):
                log.error("order %d: unexpected error", o.id, exc_info=exc)
            log.warning("ACME order %d: cleaning up failed (%s)%s", o.id, exc, "; given up" if given_up else "")
        if "removals" in values:
            next_at = at + SECOND_REMOVAL
        elif problems and not given_up:
            next_at = at + min(CLEAN_MAX, timedelta(minutes=2 ** min(o.tries, 10)))
            if o.key_until is not None and o.key_until > at:
                next_at = min(next_at, o.key_until)
        else:
            next_at = None if key_gone or o.status == orders.FETCHED else o.key_until
        orders.save(self._engine, o, at, tries=o.tries + 1 if problems else 0, next_at=next_at, key_gone=key_gone,
                    **values)

    # --- by itself ------------------------------------------------------------------------

    def _abandoned(self, at: datetime) -> None:
        """An order of a container that is gone would hold up every other one for good. Key and
        records are that one's business, should it come back."""
        with self._engine.connect() as conn:
            last = next(iter(orders.recent(conn, 1)), None)
        if (last is not None and last.store != self._store() and (last.running or last.status == orders.UPLOADING)
                and last.overdue(at, ABANDONED)):
            try:
                self._fail(last.id, Final("abandoned")) if last.running else orders.save(
                    self._engine, last, at, status=orders.FETCHED)
            except Gone:
                pass

    def _automatic(self, at: datetime) -> int | None:
        """When the main certificate ends soon: the roll-out of a successor that waits (stage 4d),
        or an order if none is there or on its way."""
        s = self._settings
        if not (s.acme_renew_days and s.acme_names and s.acme_configured):
            return None
        with self._engine.connect() as conn:
            last = next(iter(orders.recent(conn, 1)), None)
            waiting = [o for o in orders.with_certificate(conn)
                       if o.status == orders.FETCHED and set(o.names) >= set(s.acme_names)]
        if last is not None and (last.running or last.status == orders.UPLOADING):
            return None
        self._beat()
        inv = self._load()
        main = ends_soon(s, inv, at)
        if main is None:                              # not yet, NPM is away, or it has other certificates only
            return None
        if self._roll_out(inv, main, at):             # needs neither the account nor the DNS provider
            return None
        if successor_there(s, inv, [o for o in waiting if self._usable(o)], main, at):
            return None
        need = missing(s)
        if need == ["account"]:                            # maybe only its address was lost: no silent end for that
            self._beat()
            try:
                need = [] if account.recover(s, self._acme_transport) else need
            except (KeyStoreError, AcmeError):
                pass
        if need:                                           # the overview says so
            return None
        until = orders.pause_until(last)
        if until is not None and at < until:
            return None
        order_id = orders.start(self._engine, names=s.acme_names, directory=s.acme_directory,
                                store=self._store(), actor="", automatic=True, at=at)
        if order_id is not None:
            log.info("ACME order %d started: the main certificate ends on %s", order_id,
                     main.not_after.strftime("%Y-%m-%d"))
            for o in waiting:                         # no successor of anything any more: its key can go
                try:
                    orders.end(self._engine, o, at, orders.DISCARDED)
                except Gone:
                    pass
        return order_id

    def _usable(self, o: Order) -> bool:
        """False if its key should be here and is lost: then nobody can use the certificate."""
        if o.store != self._store():
            return True                               # the other container may come back; the overview tells
        try:
            account.store(self._settings).order(str(o.id))
        except KeyStoreError as exc:
            return exc.code != keystore.MISSING
        return True

    def _roll_out(self, inv: Inventory, main: CertView, at: datetime) -> bool:
        """Start the roll-out of the newest successor, if it had none: whoever stopped that one does
        not get an older one instead. One that waits in NPM since a person put it there gets a day
        for the click that switches the hosts, and none if somebody switched (or undid) something
        with it."""
        if self._roller is None or not self._settings.acme_rollout:
            return False
        with self._engine.connect() as conn:
            o = rollout.newest(conn, self._store(), set(self._settings.acme_names), main.not_after, at)
            if o is None or rollout.get(conn, o.id) is not None or not (o.status == orders.FETCHED or (
                    o.status == orders.UPLOADED and o.npm_cert_id in inv.certs
                    and at - rollout.uploaded_at(conn, o) >= BY_HAND and not rollout.touched(conn, o.npm_cert_id))):
                return False
        if not rollout.start(self._engine, o.id, main.npm.id, at):
            return False
        log.info("roll-out of order %d started: the main certificate ends on %s", o.id,
                 main.not_after.strftime("%Y-%m-%d"))
        return True
