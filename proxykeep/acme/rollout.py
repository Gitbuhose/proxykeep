# SPDX-License-Identifier: GPL-3.0-or-later
"""The roll-out of an ordered certificate without a person (stage 4d, ACME_ROLLOUT=auto): into
NPM, all proxy hosts of the main certificate, then the SSH targets. Table `acme_rollout`, one
row per order; the background job (proxykeep.acme.worker) calls `Roller.work` when a row is due.

It does what the clicks do, with the same parts and the same safeguards: the checks of an
upload, the switch with the probe host first and the stop at the first error (logged as a run,
undo included), the push to the SSH targets that are ticked by default, and the same certificate
put ready for the agents of such targets, which fetch it in their own time. What to do next follows
from the live state each time – which hosts are still on the old certificate, which targets
have not confirmed the new one –, so the process may end anywhere and nothing is done twice.

- A switch that stopped goes on later with the hosts that are left; the host it stopped at
  comes last then, so that one broken host does not hold up the others until the old
  certificate ends.
- The targets come after the first host serves the new certificate. The roll-out is through once every
  SSH target has confirmed it and it is ready for the agents; what becomes of it there shows on the
  page of the target.
- Somebody who undoes the switch, stops the roll-out or throws the certificate away has the
  last word: it never starts again for this order.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from sqlalchemy import Connection, Engine, and_, insert, or_, select, update
from sqlalchemy.exc import IntegrityError

from proxykeep import certactions, runs, sshdeliver, sshpush, sshtargets, switch, upload
from proxykeep.acme import account, keystore, orders
from proxykeep.acme.keystore import KeyStoreError
from proxykeep.acme.orders import Gone, LockLost, Order
from proxykeep.agents import deliver
from proxykeep.agents import targets as agent_targets
from proxykeep.agents.vault import Vault
from proxykeep.certcheck import Problem, TrustStore
from proxykeep.config import Settings
from proxykeep.db.tables import acme_order, acme_rollout, run, run_host
from proxykeep.inventory import Inventory
from proxykeep.providers.npm import NpmClient

log = logging.getLogger("proxykeep.acme")

RUNNING, DONE, FAILED, STOPPED = "running", "done", "failed", "stopped"
# pauses between tries in a row: something is busy or away / something is wrong
SOON = tuple(timedelta(minutes=m) for m in (1, 5, 15, 60))
SLOW = (timedelta(minutes=5), timedelta(hours=1), timedelta(hours=6), timedelta(days=1))
GIVE_UP = timedelta(days=30)              # longer than the time before the end the job starts at ...
HOSTS_ONLY = ("run", "offline", "no_probe")     # troubles of single hosts: those on other certificates go on
GIVE_UP_TRIES = 3                         # ... but not at the first look after a long sleep


@dataclass(frozen=True)
class Rollout:
    order_id: int
    status: str
    cert_from: int
    cert_to: int | None
    run_id: int | None
    push_id: int | None
    tries: int
    next_at: datetime | None
    error: str | None
    params: dict
    started_at: datetime
    updated_at: datetime
    finished_at: datetime | None

    @property
    def running(self) -> bool:
        return self.status == RUNNING


def _rollout(row) -> Rollout:
    m = dict(row._mapping)
    for name in ("next_at", "started_at", "updated_at", "finished_at"):
        m[name] = orders._utc(m[name])
    return Rollout(**{**m, "params": runs._params(m["params"])})


# --- the rows ------------------------------------------------------------------------------------

def start(engine: Engine, order_id: int, cert_from: int, at: datetime) -> bool:
    """False if this order had a roll-out already."""
    at = orders._naive(at)
    try:
        with engine.begin() as conn:
            conn.execute(update(acme_rollout).where(acme_rollout.c.status == RUNNING).values(
                status=STOPPED, error="replaced", params=None, next_at=None, updated_at=at, finished_at=at))
            conn.execute(insert(acme_rollout).values(order_id=order_id, status=RUNNING, cert_from=cert_from, tries=0,
                                                     next_at=at, started_at=at, updated_at=at))
        return True
    except IntegrityError:
        return False


def save(engine: Engine, r: Rollout, at: datetime, **values) -> Rollout:
    """Only the background job writes to a running row, and a click that ends it: raises Gone
    if that happened."""
    row = {k: orders._naive(v) if isinstance(v, datetime) else v for k, v in values.items()}
    if "params" in row:
        row["params"] = runs._dump(row["params"])
    with engine.begin() as conn:
        done = conn.execute(update(acme_rollout).where(and_(
            acme_rollout.c.order_id == r.order_id, acme_rollout.c.status == RUNNING))
            .values(**row, updated_at=orders._naive(at))).rowcount
    if done != 1:
        raise Gone(f"the roll-out of order {r.order_id} has ended")
    return replace(r, updated_at=at, **values)


def end(engine: Engine, r: Rollout, at: datetime, status: str, error: str | None = None,
        params: dict | None = None) -> Rollout:
    return save(engine, r, at, status=status, error=error, params=params or {}, next_at=None, finished_at=at)


def get(conn: Connection, order_id: int) -> Rollout | None:
    row = conn.execute(select(acme_rollout).where(acme_rollout.c.order_id == order_id)).first()
    return _rollout(row) if row else None


def latest(conn: Connection) -> Rollout | None:
    row = conn.execute(select(acme_rollout).order_by(acme_rollout.c.order_id.desc()).limit(1)).first()
    return _rollout(row) if row else None


def uploaded_at(conn: Connection, o: Order) -> datetime:
    """When the certificate was put into NPM (when it was fetched, if NPM had it already)."""
    action = certactions.get(conn, o.cert_action_id) if o.cert_action_id is not None else None
    return orders._utc(action.finished_at or action.started_at) if action is not None else o.finished_at


def touched(conn: Connection, npm_cert_id: int) -> bool:
    """Somebody has switched hosts to this certificate, or back from it."""
    return conn.execute(select(run.c.id).where(or_(run.c.cert_to == npm_cert_id, run.c.cert_from == npm_cert_id))
                        .limit(1)).first() is not None


def newest(conn: Connection, store: str, names: set[str], main_ends: datetime | None, at: datetime) -> Order | None:
    """The order a roll-out would take: the newest successor. Older ones never get their turn."""
    return next((o for o in orders.with_certificate(conn) if o.store == store and set(o.names) >= names
                 and orders.is_successor(o.not_after, main_ends, at)), None)


def due(conn: Connection, at: datetime) -> list[tuple[int, str]]:
    """Orders whose roll-out goes on now, each with the folder that holds its key (orders.due)."""
    return [(r.order_id, r.store) for r in conn.execute(
        select(acme_rollout.c.order_id, acme_order.c.store)
        .join(acme_order, acme_order.c.id == acme_rollout.c.order_id)
        .where(acme_rollout.c.next_at <= orders._naive(at)).order_by(acme_rollout.c.order_id))]


# --- into NPM: the same for the click and the roll-out ------------------------------------------

def _settle(engine: Engine, order: Order, now: Callable[[], datetime], **values) -> Order:
    """Out of `uploading`. An upload that took longer than any can (a computer that slept)
    finds the row back in `fetched`; its result counts all the same."""
    for again in (False, True):
        try:
            at = now()
            return orders.save(engine, order, at, **{"next_at": at, **values})
        except Gone:
            with engine.connect() as conn:
                order = orders.get(conn, order.id)
            if again or values["status"] == orders.FETCHED:
                log.warning("ACME order %d: its state changed during the upload", order.id)
                return order
    raise AssertionError                                   # not reached


def into_npm(engine: Engine, order: Order, checked: upload.Checked, inv: Inventory, *,
             open_npm: Callable[[], NpmClient], actor: str, now: Callable[[], datetime],
             keep_key: bool) -> tuple[Order, int | None, upload.Result | None]:
    """The certificate of a fetched order into NPM; returns its id there. Raises Gone if somebody
    else is at it. No result: it was there already (a process that ended had put it there)."""
    at = now()
    order = orders.save(engine, order, at, status=orders.UPLOADING, next_at=at + certactions.STALE)
    there = next((i for i, c in inv.certs.items() if c.info is not None and c.info.sha256 == order.sha256), None)
    result = None
    if there is not None:
        log.info("ACME order %d: its certificate is in NPM already (%d)", order.id, there)
    else:
        try:
            result = upload.run(engine, open_npm, checked, actor, known=set(inv.certs))
        finally:
            if result is None or not result.ok:
                order = _settle(engine, order, now, status=orders.FETCHED)
        if not result.ok:
            return order, None, result
    npm_id = result.npm_id if result is not None else there
    order = _settle(engine, order, now, status=orders.UPLOADED, npm_cert_id=npm_id,
                    cert_action_id=result.action_id if result else None,
                    key_until=now() + (orders.KEEP_KEY if keep_key else timedelta()))
    return order, npm_id, result


# --- the work ------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Tools:
    """What the web application uses for the clicks."""
    open_npm: Callable[[], NpmClient]
    runner: Callable[[], switch.Runner]
    push: Callable


@dataclass(frozen=True)
class Trouble:
    """Why the roll-out is not through: `rollout.err.<key>`."""
    key: str
    params: dict = field(default_factory=dict)
    soon: bool = False                # nothing is wrong, only busy or away
    progress: bool = False            # something was done all the same: the pauses begin anew
    final: str | None = None          # the status it ends with


class Stop(Exception):
    def __init__(self, trouble: Trouble):
        self.trouble = trouble
        super().__init__(trouble.key)


def _problems(problems: list[Problem]) -> Trouble:
    return Trouble("check", {"problems": [
        {"key": p.key, "params": {k: v.isoformat() if isinstance(v, datetime) else v for k, v in p.params.items()}}
        for p in problems]})


def _plain(sha256: str | None) -> str:
    return (sha256 or "").replace(":", "").lower()


class Roller:
    """`beat` renews the lock of the background job before a call that leaves the process and
    raises LockLost, `alive` renews it and never raises (inside a switch or a push, which must
    not be cut off between two calls)."""

    def __init__(self, settings: Settings, engine: Engine, tools: Tools, *, trust: TrustStore,
                 load: Callable[[], Inventory], now: Callable[[], datetime], beat: Callable[[], None],
                 alive: Callable[[], None]):
        self._settings, self._engine, self._tools, self._trust = settings, engine, tools, trust
        self._load, self._now, self._beat, self._alive = load, now, beat, alive
        self._vault = Vault(settings.data_dir)

    def work(self, order_id: int) -> None:
        """Everything that can be done now, then `done` or the time of the next try."""
        with self._engine.connect() as conn:
            r = get(conn, order_id)
        if r is None or not r.running:
            return
        try:
            try:
                trouble = self._go(r)
            except Stop as exc:
                trouble = exc.trouble
            except (Gone, LockLost):
                raise
            except Exception:  # noqa: BLE001 - never the key in a message: tracebacks hold no values
                log.exception("roll-out of order %d: unexpected error", order_id)
                trouble = Trouble("internal")
            self._note(order_id, trouble)
        except Gone:                                       # a click ended it
            log.info("the roll-out of order %d was ended by somebody", order_id)

    def _note(self, order_id: int, t: Trouble) -> None:
        with self._engine.connect() as conn:
            r = get(conn, order_id)                        # with the run and the push of this look
        at = self._now()
        if t.final is not None:
            end(self._engine, r, at, t.final, None if t.final == DONE else t.key, t.params)
            log.log(logging.INFO if t.final == DONE else logging.WARNING, "roll-out of order %d: %s %s %s", order_id,
                    t.final, "" if t.final == DONE else t.key, t.params or "")
            return
        tries = 0 if t.progress else r.tries
        if at - r.started_at > GIVE_UP and tries >= GIVE_UP_TRIES:
            end(self._engine, r, at, FAILED, t.key, t.params)
            log.warning("roll-out of order %d given up: %s %s", order_id, t.key, t.params)
            return
        pauses = SOON if t.soon else SLOW
        wait = pauses[min(tries, len(pauses) - 1)]
        save(self._engine, r, at, error=t.key, params=t.params, tries=tries + 1, next_at=at + wait)
        log.warning("roll-out of order %d: %s %s; next try in %d s", order_id, t.key, t.params, wait.total_seconds())

    def _go(self, r: Rollout) -> Trouble:
        if not self._settings.acme_rollout:
            return Trouble("off", final=STOPPED)
        with self._engine.connect() as conn:
            o = orders.get(conn, r.order_id)
        if o.status == orders.FETCHED:
            o = self._upload(r, o)
        if o.status == orders.UPLOADING:
            return Trouble("uploading", soon=True)
        if o.status != orders.UPLOADED or o.npm_cert_id is None:
            return Trouble("discarded", final=STOPPED)
        if r.cert_to != o.npm_cert_id:
            r = save(self._engine, r, self._now(), cert_to=o.npm_cert_id, tries=0, error=None, params={})
        trouble, left = self._hosts(r, o)
        if trouble is None or trouble.key in HOSTS_ONLY:
            trouble, others = self._others(r, o, trouble)
            left += others
        served = trouble is None or trouble.key != "busy" and self._serves(r)    # busy: maybe an undo
        behind = self._targets(r, o) if served else None
        if trouble is not None:                            # the hosts matter more; both are tried again
            return trouble
        return behind or Trouble("done", {"left": left} if left else {}, final=DONE)

    def _live(self) -> Inventory:
        self._beat()
        inv = self._load()
        if not inv.npm_ok:
            raise Stop(Trouble("npm", soon=True))
        return inv

    def _checked(self, o: Order, inv: Inventory | None = None) -> upload.Checked:
        try:
            key = keystore.key_pem(account.store(self._settings).order(str(o.id)))
        except KeyStoreError as exc:
            raise Stop(Trouble("key", {"code": exc.code},
                               final=FAILED if exc.code == keystore.MISSING else None)) from None
        checked = upload.check("", o.certificate, "", key, self._trust, inv)
        if not checked.ok:
            raise Stop(_problems(checked.problems))
        return checked

    # --- the certificate ------------------------------------------------------------------

    def _upload(self, r: Rollout, o: Order) -> Order:
        inv = self._live()
        checked = self._checked(o, inv)
        with self._engine.connect() as conn:
            rows, agents = sshtargets.all_rows(conn), agent_targets.all_rows(conn)
        # also for those a person sends it to later; without an SSH key only if the roll-out waits for one
        keep = bool(agents) or bool(rows) and (self._settings.ssh_key_file is not None
                                               or any(t.push_default for t in rows))
        self._beat()
        save(self._engine, r, self._now())                 # stopped while NPM was read: Gone, no upload
        o, _npm_id, result = into_npm(self._engine, o, checked, inv, open_npm=self._tools.open_npm, actor="",
                                      now=self._now, keep_key=keep)
        if result is not None and not result.ok:
            raise Stop(Trouble("upload", {"message": result.message, "params": result.params}))
        return o

    # --- the proxy hosts ------------------------------------------------------------------

    def _undone(self, r: Rollout) -> bool:
        with self._engine.connect() as conn:
            return conn.execute(select(run.c.id).where(run.c.kind == runs.UNDO, run.c.cert_from == r.cert_to)
                                .limit(1)).first() is not None

    def _serves(self, r: Rollout) -> bool:
        """A host was switched to the new certificate; the first one was probed."""
        with self._engine.connect() as conn:
            return conn.execute(select(run_host.c.id).where(
                run_host.c.cert_to == r.cert_to, run_host.c.status == runs.OK).limit(1)).first() is not None

    def _failed(self, r: Rollout) -> dict[int, tuple[int, bool]]:
        """The hosts whose last switch to the new certificate was one from the old one and did not end
        well, or did not end: (the smaller, the longer ago; was it left on the new certificate?)."""
        with self._engine.connect() as conn:
            last = {x.npm_host_id: x for x in conn.execute(
                select(run_host).where(run_host.c.cert_to == r.cert_to).order_by(run_host.c.id))}
        return {host: (x.id, x.status == runs.PENDING or json.loads(x.params or "{}").get("revert") == "failed")
                for host, x in last.items() if x.cert_from == r.cert_from and x.status in (runs.PENDING, runs.ERROR)}

    def _put_back(self, r: Rollout, holder: str, inv: Inventory) -> tuple[int, int]:
        """Hosts left on the new certificate by a process that ended before it could probe them or
        put them back, or because putting back failed: do it now, so that a run of its own switches
        and probes them. Returns how many are back and how many are not."""
        failed = self._failed(r)
        hosts = [v.host for v in inv.hosts if v.host.certificate_id == r.cert_to
                 and failed.get(v.host.id, (0, False))[1]]
        if r.cert_from not in inv.certs:                   # deleted: nothing to go back to
            served = self._serves(r)
            return 0, sum(1 for h in hosts if not served or h.enabled and h.nginx_online is False)
        back = 0
        if hosts:
            with self._tools.open_npm() as npm:
                for h in hosts:
                    self._beat()
                    if not runs.heartbeat(self._engine, holder):
                        raise LockLost
                    how = switch.revert_one(npm, switch.Step(h.id, h.domains, h.enabled, r.cert_from, r.cert_to))
                    log.warning("proxy host %d: left on certificate %d by an earlier run, put back: %s", h.id,
                                r.cert_to, how)
                    back += how != "failed"
        return back, len(hosts) - back

    def _nothing_to_switch(self, r: Rollout, inv: Inventory, left: int) -> None:
        """Through, if a host is on the new certificate. If none is, somebody has moved them
        elsewhere: then the SSH targets are none of our business either."""
        if any(v.host.certificate_id == r.cert_to for v in inv.hosts):
            return
        raise Stop(Trouble("no_host", {"n": left}, final=FAILED) if left else Trouble("elsewhere", final=STOPPED))

    def _hosts(self, r: Rollout, o: Order, *, first: bool = True, troubled: bool = False,
               ) -> tuple[Trouble | None, int]:
        """Switch every host that is still on the old certificate; also how many cannot be. `first`:
        it is the one the roll-out began with, whose hosts decide if there is anything to do at all.
        `troubled`: hosts of another certificate failed in this look."""
        self._beat()
        holder = runs.acquire(self._engine)
        if holder is None:
            return Trouble("busy", soon=True), 0
        try:
            runs.abort_dead(self._engine)
            if self._undone(r):                            # asked under the lock: no undo can start now
                raise Stop(Trouble("undone", final=STOPPED))
            inv = self._live()
            new = inv.certs.get(r.cert_to)
            if new is None or new.info is None or new.info.sha256 != o.sha256:
                raise Stop(Trouble("gone", {"id": r.cert_to}, final=FAILED))
            back, stuck = self._put_back(r, holder, inv)
            if back:
                inv = self._live()
            through = Trouble("offline", {"n": stuck}) if stuck else None      # the others go on
            if r.cert_from not in inv.certs:               # deleted, so no host has it
                if first:
                    self._nothing_to_switch(r, inv, 0)
                runs.release(self._engine, holder)
                return through, 0
            own = set(self._settings.allowed_hosts)        # ProxyKeep's own names, if they are set
            plan = switch.build(inv, r.cert_from, r.cert_to, own, self._trust)
            if not plan.ok:
                raise Stop(_problems(plan.problems))
            chosen = [p for p in plan.hosts if p.preselected]
            left = len(plan.hosts) - len(chosen)
            if not chosen:
                if first:
                    self._nothing_to_switch(r, inv, left)
                runs.release(self._engine, holder)
                return through, left
            steps = self._steps(r, plan, chosen, own)
            if self._settings.probe_target is not None and not any(s.probe for s in steps) \
                    and (troubled or self._probe_lost(r, steps)) and not self._serves(r):
                runs.release(self._engine, holder)
                return through or Trouble("no_probe", {"n": len(steps)}), left
            runner = replace(self._tools.runner(), alive=self._alive)
            save(self._engine, r, self._now())             # a stop while NPM was read: Gone, no run
            run_id = runs.start(self._engine, kind=runs.SWITCH, cert_from=r.cert_from, cert_to=r.cert_to,
                                cert_from_name=plan.source.npm.name or f"#{r.cert_from}",
                                cert_to_name=plan.target.npm.name or f"#{r.cert_to}", actor="",
                                hosts_planned=len(steps))
            runs.heartbeat(self._engine, holder, run_id)
        except BaseException:
            runs.release(self._engine, holder)
            raise
        log.info("switch run %d started by itself: %d proxy hosts from certificate %d to %d", run_id, len(steps),
                 r.cert_from, r.cert_to)
        try:
            save(self._engine, r, self._now(), run_id=run_id)
        except Exception as exc:  # noqa: BLE001 - Gone: stopped just now. The run is in the log: carry it out
            log.info("switch run %d goes on (%s)", run_id, type(exc).__name__)
        status = runner.execute(run_id, holder, steps, target_sha256=plan.target.info.sha256)
        if status == runs.OK:
            return through and replace(through, progress=True), left
        with self._engine.connect() as conn:
            done = runs.get(conn, run_id).hosts_done
        return Trouble("run", {"id": run_id}, progress=done > 0), left

    def _others(self, r: Rollout, o: Order, trouble: Trouble | None) -> tuple[Trouble | None, int]:
        """The hosts on other certificates, whatever happened to single hosts of the first one; that
        trouble stays the one to report. The row keeps the first certificate."""
        left = 0
        try:
            more, left = self._left_behind(r)
            for cert_from in more:
                t, n = self._hosts(replace(r, cert_from=cert_from), o, first=False, troubled=trouble is not None)
                left += n                                          # a host put back may be among them
                if t is not None and t.key not in HOSTS_ONLY:      # the switch lock is taken: maybe an undo
                    return t, left
                trouble = t if trouble is None else replace(
                    trouble, progress=trouble.progress or t is None or t.progress)
        except Stop as exc:
            if trouble is None or exc.trouble.final is not None:
                raise
        return trouble, left

    def _left_behind(self, r: Rollout) -> tuple[list[int], int]:
        """Other certificates that earlier roll-outs switched hosts from or to and that still have
        hosts which can be switched now: they failed at the time, or a newer certificate came first.
        Or that this roll-out switched a host from which it left on the new one by a failure: it must
        go back first. Also how many hosts on the certificates that need no look cannot be switched."""
        with self._engine.connect() as conn:
            known = {i for row in conn.execute(select(acme_rollout.c.cert_from, acme_rollout.c.cert_to)) for i in row}
        if not known - {None, r.cert_from, r.cert_to}:
            return [], 0
        inv, more, left = self._live(), [], 0
        here = {v.host.id for v in inv.hosts if v.host.certificate_id == r.cert_to}
        for i in sorted(known - {None, r.cert_from, r.cert_to}):
            stuck = any(h in here and on_new for h, (_, on_new) in self._failed(replace(r, cert_from=i)).items())
            plan = switch.build(inv, i, r.cert_to, set(self._settings.allowed_hosts), self._trust)
            if stuck or plan.ok and any(p.preselected for p in plan.hosts):
                more.append(i)
            elif plan.ok:
                left += len(plan.hosts)
        return more, left

    def _steps(self, r: Rollout, plan: switch.Plan, chosen: list[switch.PlanHost], own: set[str]) -> list[switch.Step]:
        """In the order of every switch, but the hosts earlier tries stopped at come last, the one that
        was tried last at the very end. If only such a host can be probed, one of them still goes
        first: no host is switched ahead of the probe."""
        failed = self._failed(r)
        first = switch.ordered_selection([p for p in chosen if p.id not in failed], plan.target, own)
        again = [switch.ordered_selection([p], plan.target, own)[0] for p in
                 sorted((p for p in chosen if p.id in failed), key=lambda p: (p.own, failed[p.id][0]))]
        probe = [] if any(p.probe for p in first) else [p for p in again if p.probe][:1]
        rest = [replace(p, probe=False) for p in again if p not in probe]
        return switch.steps_for([*probe, *first, *rest], r.cert_from, r.cert_to)

    def _probe_lost(self, r: Rollout, steps: list[switch.Step]) -> bool:
        """Did a probe fail, or an earlier try at a host that cannot be tried again now (the one to
        probe, as a rule)? Then no host goes without a probe. A failure of hosts that never could be
        probed says nothing about one: they are simply tried again. Unlike in `_failed`, what happened
        to a host on its way from another certificate since does not make up for it."""
        with self._engine.connect() as conn:
            rows = conn.execute(select(run_host).where(
                run_host.c.cert_from == r.cert_from, run_host.c.cert_to == r.cert_to).order_by(run_host.c.id)).all()
        last = {x.npm_host_id: x.status for x in rows}
        again = {s.host_id for s in steps}
        return any(x.message == "host.msg.probe_failed" for x in rows) or any(
            status in (runs.PENDING, runs.ERROR) and host not in again for host, status in last.items())

    # --- the targets ----------------------------------------------------------------------

    def _open_agents(self, o: Order) -> list[agent_targets.Row]:
        """Connected, ticked by default, and the certificate neither confirmed, waiting nor withdrawn. One that
        never was connected does not hold the roll-out up."""
        sha = _plain(o.sha256)
        with self._engine.connect() as conn:
            latest = deliver.latest(conn)
            rows = [t for t in agent_targets.all_rows(conn) if t.push_default and t.paired and t.last_sha256 != sha
                    and not (t.id in latest and latest[t.id].sha256 == sha
                             and (latest[t.id].open or latest[t.id].kind == deliver.WITHDRAWN))]
        if not rows:
            return []                                      # and no folder made for nothing
        try:
            store = self._vault.store_id()
        except KeyStoreError:
            return rows                                    # told when they are offered
        return [t for t in rows if t.store == store]       # those of another container are its own matter

    def _open_targets(self, o: Order) -> list[sshtargets.Row]:
        """Ticked by default and not known to have this certificate."""
        with self._engine.connect() as conn:
            return [t for t in sshtargets.all_rows(conn) if t.push_default and t.last_sha256 != _plain(o.sha256)]

    def _targets(self, r: Rollout, o: Order) -> Trouble | None:
        todo, agents = self._open_targets(o), self._open_agents(o)
        if not todo and not agents:
            return None
        with self._engine.connect() as conn:
            o = orders.get(conn, o.id)                     # somebody may have deleted the key meanwhile
        if not o.has_key or (o.key_until is not None and o.key_until <= self._now()):
            return Trouble("key_gone", {"n": len(todo) + len(agents)}, final=FAILED)
        client = blocked = None
        try:
            client = sshpush.load_client_key(self._settings.ssh_key_file) if todo else None
        except sshpush.ClientKeyError as exc:
            blocked = exc.code
            if not agents:
                return Trouble("ssh_key", {"code": blocked})
        try:
            checked = self._checked(o)
        except Stop as exc:
            return exc.trouble
        payload = sshpush.bundle(checked.certificate_pem, checked.chain_pem, checked.key)
        problem = sshpush.limits_problem(payload)
        if problem:
            return _problems([problem])
        self._beat()
        save(self._engine, r, self._now())                 # stopped during the switch: the key stays here
        if self._undone(r):
            return Trouble("undone", final=STOPPED)
        behind = self._offer(o, checked, payload, agents) if agents else None
        if not todo:
            return behind
        if client is None:
            return Trouble("ssh_key", {"code": blocked}, progress=bool(agents) and behind is None)
        push_id = sshdeliver.start(self._engine, cert_action_id=o.cert_action_id, name=checked.name,
                                   sha256=_plain(o.sha256), not_after=checked.info.not_after, actor="", targets=todo)
        log.info("push %d of %r to %d SSH target(s) started by itself", push_id, checked.name, len(todo))
        try:
            save(self._engine, r, self._now(), push_id=push_id)
        except Exception:
            sshdeliver.close_now(self._engine, push_id)
            raise

        def push(*args):
            self._alive()
            return self._tools.push(*args)
        sshdeliver.run(self._engine, push_id, payload, client, push=push)
        left = self._open_targets(o)
        return Trouble("targets", {"n": len(left)}, progress=len(left) < len(todo)) if left else behind

    def _offer(self, o: Order, checked: upload.Checked, payload, agents: list[agent_targets.Row]) -> Trouble | None:
        deliver.offer(self._engine, self._vault, agents, payload, name=checked.name, sha256=_plain(o.sha256),
                      not_after=checked.info.not_after, actor="", cert_action_id=o.cert_action_id)
        left = self._open_agents(o)
        log.info("%r waits for %d agent(s), put ready by itself", checked.name, len(agents) - len(left))
        return Trouble("agents", {"n": len(left)}) if left else None
