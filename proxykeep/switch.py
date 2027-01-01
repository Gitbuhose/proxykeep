# SPDX-License-Identifier: GPL-3.0-or-later
"""Certificate switch (stage 2): move proxy hosts from one certificate to another, with a
log per host, a TLS probe after the first host, a stop at the first error, and undo.

Order of the hosts (taken over from HomeKeep): the probe host first – the first enabled
host whose names the new certificate covers and that does not carry ProxyKeep's own
name –, then the other enabled hosts, then the disabled ones, and hosts that carry the
name ProxyKeep was reached under last. Within a group by name.

Per host: row `pending` → PUT with only `certificate_id` → if the answer is not clean,
read the host back (NPM saves the id before its nginx test, so an error answer can still
mean "switched"). After the probe host: wait 2 s, ask NPM over TLS which certificate it
serves for that name; it must be the new one (second try after 2 more seconds).
At the first error the host is put back once and the run stops; hosts switched before
stay switched (undo puts them back).

Undo uses the live state: only hosts that are *now* on the run's new certificate go
back; the others are recorded as skipped.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import Engine

from proxykeep import runs
from proxykeep.certcheck import ChainResult, Problem, TrustStore, check_target
from proxykeep.inventory import CertView, HostView, Inventory
from proxykeep.providers import NOT_FOUND, ProviderError
from proxykeep.providers.npm import NpmClient, ProxyHost
from proxykeep.tlsprobe import ProbeError

log = logging.getLogger("proxykeep.switch")
PROBE_WAIT = 2.0                 # measured in HomeKeep: nginx served the new certificate after 2 s


@dataclass(frozen=True)
class PlanHost:
    view: HostView
    covered: bool                # the new certificate covers every name of the host
    probe: bool
    own: bool
    preselected: bool
    marks: tuple[str, ...]       # probe, own, disabled, nginx_error, uncovered

    @property
    def id(self) -> int:
        return self.view.host.id

    @property
    def selectable(self) -> bool:
        return self.covered


@dataclass
class Plan:
    source: CertView | None
    target: CertView | None
    hosts: list[PlanHost] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)
    chain: ChainResult | None = None

    @property
    def ok(self) -> bool:
        return self.source is not None and self.target is not None and not self.problems

    @property
    def selectable(self) -> list[PlanHost]:
        return [p for p in self.hosts if p.selectable]


def probe_name(host: ProxyHost) -> str | None:
    """The name to send as SNI: the first name of the host that is not a wildcard."""
    return next((d for d in host.domains if not d.startswith("*.")), None)


def _covered(view: HostView, target: CertView | None) -> bool:
    return target is not None and bool(view.host.domains) and all(target.covers(d) is True
                                                                  for d in view.host.domains)


def order(views: list[HostView], target: CertView | None, own: set[str]) -> list[PlanHost]:
    """Hosts in run order with their marks (see module text)."""
    def key(v: HostView):
        return (v.host.domains[0] if v.host.domains else "", v.host.id)

    items = []
    for v in sorted(views, key=key):
        h = v.host
        covered = _covered(v, target)
        is_own = any(d in own for d in h.domains)
        items.append((v, covered, is_own))
    probe_id = next((v.host.id for v, covered, is_own in items
                     if covered and not is_own and v.host.enabled and v.host.nginx_online is not False
                     and probe_name(v.host)), None)
    out = []
    for v, covered, is_own in items:
        h = v.host
        marks = []
        if h.id == probe_id:
            marks.append("probe")
        if is_own:
            marks.append("own")
        if not h.enabled:
            marks.append("disabled")
        if h.nginx_online is False:
            marks.append("nginx_error")
        if not covered:
            marks.append("uncovered")
        out.append(PlanHost(v, covered, h.id == probe_id, is_own, covered and h.nginx_online is not False,
                            tuple(marks)))

    def group(p: PlanHost) -> int:
        if p.probe:
            return 0
        if p.own:
            return 3
        return 1 if p.view.host.enabled else 2
    return sorted(out, key=lambda p: group(p))            # stable: names stay sorted within a group


def build(inv: Inventory, from_id: int | None, to_id: int | None, own: set[str], trust: TrustStore,
          now: datetime | None = None, *, undo: bool = False) -> Plan:
    """Preview of a switch from `from_id` to `to_id` with all hosts on `from_id`."""
    now = now or datetime.now(UTC)
    source = inv.certs.get(from_id) if from_id else None
    target = inv.certs.get(to_id) if to_id else None
    plan = Plan(source, target)
    if source is None:
        plan.problems.append(Problem("no_source"))
    if target is None:
        plan.problems.append(Problem("no_target"))
    else:
        problems, plan.chain = check_target(target, source, trust, now, undo=undo)
        plan.problems += problems
    if source is not None:
        plan.hosts = order([v for v in inv.hosts if v.host.certificate_id == source.npm.id], target, own)
    return plan


def proposal(inv: Inventory, from_id: int | None, trust: TrustStore, now: datetime | None = None) -> int | None:
    """The certificate that passes every check and lives longest, or None."""
    now = now or datetime.now(UTC)
    source = inv.certs.get(from_id) if from_id else None
    best = None
    for cv in inv.certs.values():
        if source is not None and cv.npm.id == source.npm.id:
            continue
        problems, _ = check_target(cv, source, trust, now)
        if not problems and (best is None or cv.not_after > best.not_after):
            best = cv
    return best.npm.id if best else None


# --- undo --------------------------------------------------------------------------------------

@dataclass
class UndoPlan:
    plan: Plan                                         # target = the run's old certificate
    back: list[PlanHost] = field(default_factory=list)
    skip: list[tuple[runs.RunHost, str, dict]] = field(default_factory=list)   # row, reason key, params

    @property
    def ok(self) -> bool:
        return self.plan.target is not None and not self.plan.problems and bool(self.back)


def build_undo(inv: Inventory, original: runs.Run, rows: list[runs.RunHost], own: set[str], trust: TrustStore,
               now: datetime | None = None) -> UndoPlan:
    now = now or datetime.now(UTC)
    source = inv.certs.get(original.cert_to)
    target = inv.certs.get(original.cert_from)
    plan = Plan(source, target)
    if target is None:
        plan.problems.append(Problem("no_target"))
    else:
        problems, plan.chain = check_target(target, source, trust, now, undo=True)
        plan.problems += [p for p in problems if p.key != "same"]
    undo = UndoPlan(plan)
    live = {v.host.id: v for v in inv.hosts}
    candidates = []
    for row in rows:
        if row.status not in (runs.OK, runs.PENDING, runs.ERROR):
            continue
        v = live.get(row.npm_host_id)
        if v is None:
            undo.skip.append((row, "undo.skip.gone", {}))
        elif v.host.certificate_id == original.cert_from:
            undo.skip.append((row, "undo.skip.back", {}))     # put back at the stop, or by hand
        elif v.host.certificate_id != original.cert_to:
            undo.skip.append((row, "undo.skip.moved", {"cert": v.host.certificate_id}))
        else:
            candidates.append(v)
    for p in order(candidates, target, own):
        if p.covered:
            undo.back.append(p)
        else:
            undo.skip.append((next(r for r in rows if r.npm_host_id == p.id), "undo.skip.uncovered", {}))
    return undo


def ordered_selection(plan_hosts: list[PlanHost], target: CertView, own: set[str]) -> list[PlanHost]:
    """The chosen hosts in run order (the probe host is picked among them)."""
    return order([p.view for p in plan_hosts], target, own)


# --- the run -----------------------------------------------------------------------------------

@dataclass(frozen=True)
class Step:
    host_id: int
    domains: tuple[str, ...]
    enabled: bool
    cert_from: int
    cert_to: int
    probe: str | None = None          # SNI name when this host is the probe host
    may_probe: bool = False           # could stand in as probe host (same rules as in order())


def steps_for(hosts: list[PlanHost], cert_from: int, cert_to: int) -> list[Step]:
    out = []
    for p in hosts:
        h = p.view.host
        eligible = p.covered and not p.own and h.enabled and h.nginx_online is not False and bool(probe_name(h))
        out.append(Step(p.id, h.domains, h.enabled, cert_from, cert_to, probe_name(h) if p.probe else None,
                        eligible))
    return out


@dataclass(frozen=True)
class Outcome:
    status: str                       # ok or error
    online: bool | None
    message: str | None = None
    params: dict = field(default_factory=dict)
    revert: bool = False              # the host may stand on the new certificate: put it back


def _err(exc: ProviderError) -> dict:
    return {"kind": exc.kind, "status": exc.status or ""}


def _clean(h: ProxyHost, step: Step, cert: int) -> bool | None:
    """True: on `cert` and nginx fine; False: on `cert` with an nginx error; None: not on it
    or nginx state unknown for an enabled host."""
    if h.id != step.host_id or h.certificate_id != cert:
        return None
    if not step.enabled:
        return True                   # NPM does not test nginx for a disabled host
    if h.nginx_online is None:
        return None
    return h.nginx_online


def switch_one(npm: NpmClient, step: Step, beat: Callable[[], bool] = lambda: True,
               sent: list | None = None) -> Outcome:
    """One host: read it, PUT the new certificate, read back if the answer is not clean.
    `beat` renews the lock between the calls (False: lost); `sent` gets an entry the
    moment the PUT goes out, so the caller knows whether anything may need putting back."""
    try:
        before = npm.proxy_host(step.host_id)
    except ProviderError as exc:
        if exc.kind == NOT_FOUND:                     # deleted since the plan
            return Outcome(runs.SKIPPED, None, "host.msg.gone", {})
        return Outcome(runs.ERROR, None, "host.msg.read_before", _err(exc))
    if before.certificate_id != step.cert_from:       # changed since the plan: leave it alone
        return Outcome(runs.SKIPPED, before.nginx_online, "host.msg.moved", {"cert": before.certificate_id})
    if beat() is False:                               # the lock is gone: nothing sent, nothing to undo
        return Outcome(runs.ERROR, None, "host.msg.lock_lost", {})
    if sent is not None:
        sent.append(step.host_id)
    put_error = None
    try:
        h = npm.set_certificate(step.host_id, step.cert_to)
        if _clean(h, step, step.cert_to) is True:
            return Outcome(runs.OK, h.nginx_online if step.enabled else None)
    except ProviderError as exc:
        put_error = exc
    beat()
    try:
        h = npm.proxy_host(step.host_id)                  # the id may be saved despite an error
    except ProviderError as exc:
        params = {"read": exc.kind}
        if put_error:
            params.update(_err(put_error))
        return Outcome(runs.ERROR, None, "host.msg.unknown", params, revert=True)
    params = _err(put_error) if put_error else {}
    if h.certificate_id == step.cert_to:
        state = _clean(h, step, step.cert_to)
        if state is False:
            return Outcome(runs.ERROR, False, "host.msg.nginx_error", params, revert=True)
        if state is None:
            return Outcome(runs.OK, None, "host.msg.nginx_unknown", params)
        return Outcome(runs.OK, True, "host.msg.confirmed" if put_error else None, params)
    if h.certificate_id == step.cert_from:
        return Outcome(runs.ERROR, h.nginx_online, "host.msg.not_switched", params)
    return Outcome(runs.ERROR, h.nginx_online, "host.msg.changed", {**params, "cert": h.certificate_id})


def revert_one(npm: NpmClient, step: Step) -> str:
    """Put one host back on its old certificate: ok, nginx_error or failed. Never raises."""
    try:
        h = npm.set_certificate(step.host_id, step.cert_from)
    except Exception:  # noqa: BLE001 - whatever went wrong, look at the host
        try:
            h = npm.proxy_host(step.host_id)
        except Exception:  # noqa: BLE001
            return "failed"
    if h.certificate_id != step.cert_from:
        return "failed"
    return "nginx_error" if step.enabled and h.nginx_online is False else "ok"


@dataclass
class Runner:
    """Carries out one run. `probe(host, port, name)` returns the SHA-256 NPM serves;
    None switches the probe off."""
    engine: Engine
    open_npm: Callable[[], NpmClient]
    probe: Callable[[str, int, str], str] | None
    probe_target: tuple[str, int] | None
    sleep: Callable[[float], None] = time.sleep
    alive: Callable[[], None] = lambda: None        # called with every renewal of the lock

    def _probe(self, name: str, want: str) -> tuple[bool, dict]:
        host, port = self.probe_target
        last: dict = {}
        for attempt in range(2):
            self.sleep(PROBE_WAIT)
            try:
                served = self.probe(host, port, name)
            except ProbeError as exc:
                last = {"probe": exc.kind}
                continue
            if served == want:
                return True, {}
            last = {"probe": "other_cert"}
            log.info("tls probe attempt %d for host name: NPM serves a different certificate", attempt + 1)
        return False, last

    def _one(self, npm: NpmClient, step: Step, probe: str | None, target_sha256: str | None,
             beat: Callable[[], object]) -> Outcome:
        """Switch one host and, if `probe` is a name, probe it. Any failure after the
        request may have gone out puts the host back once."""
        sent: list = []
        try:
            out = switch_one(npm, step, beat, sent)
            if out.status == runs.OK and probe:
                beat()
                ok, probe_params = self._probe(probe, target_sha256)
                if not ok:
                    out = Outcome(runs.ERROR, out.online, "host.msg.probe_failed", {**probe_params, "name": probe},
                                  revert=True)
        except Exception as exc:  # noqa: BLE001 - e.g. a name that cannot go out as SNI
            log.error("proxy host %d: %s during the switch", step.host_id, type(exc).__name__)
            out = Outcome(runs.ERROR, None, "host.msg.internal" if sent else "host.msg.internal_unsent",
                          {"error": type(exc).__name__}, revert=bool(sent))
        if out.revert:
            try:
                beat()
            except Exception:  # noqa: BLE001 - putting the host back comes first
                log.error("proxy host %d: could not renew the lock before putting it back", step.host_id)
            out.params["revert"] = revert_one(npm, step)
        return out

    def execute(self, run_id: int, holder: str, steps: list[Step], *, target_sha256: str | None,
                undo_of: int | None = None) -> str:
        done = 0
        status, message, params = runs.OK, None, {}
        probing = bool(self.probe and self.probe_target and target_sha256)
        probe_due = any(s.probe for s in steps)          # moves on if the probe host is skipped
        probed = False
        lost = []

        def beat() -> bool:
            self.alive()
            if runs.heartbeat(self.engine, holder, run_id):
                return True
            lost.append(True)
            return False

        try:
            with self.open_npm() as npm:
                for step in steps:
                    beat()
                    if lost:
                        status, message = runs.ERROR, "run.msg.lock_lost"
                        break
                    row = runs.host_pending(self.engine, run_id, step.host_id, step.domains, step.cert_from,
                                            step.cert_to)
                    start = time.monotonic()
                    name = None
                    if probe_due and probing and (step.probe or step.may_probe):
                        name = step.probe or next((d for d in step.domains if not d.startswith("*.")), None)
                    out = self._one(npm, step, name, target_sha256, beat)
                    ms = int((time.monotonic() - start) * 1000)
                    runs.host_result(self.engine, row, out.status, nginx_online=out.online, duration_ms=ms,
                                     message=out.message, params=out.params or None)
                    if out.status == runs.SKIPPED:
                        continue
                    if out.status != runs.OK and lost:
                        status, message = runs.ERROR, "run.msg.lock_lost"
                        break
                    if out.status != runs.OK:
                        status, message = runs.ERROR, "run.msg.halted"
                        params = {"host": step.domains[0] if step.domains else f"#{step.host_id}"}
                        log.warning("switch run %d stopped at proxy host %d", run_id, step.host_id)
                        break
                    if name:
                        probe_due, probed = False, True
                    done += 1
                    runs.progress(self.engine, run_id, done)
                    if undo_of is not None:
                        runs.mark_reverted(self.engine, undo_of, step.host_id)
                    if lost:
                        status, message = runs.ERROR, "run.msg.lock_lost"
                        break
            if status == runs.OK and done and not probed:
                message = "run.msg.no_probe" if probe_due and not probing else "run.msg.no_probe_host"
        except Exception as exc:  # noqa: BLE001 - the run must end in the log, whatever happened
            log.error("switch run %d failed: %s", run_id, type(exc).__name__)
            status, message, params = runs.ERROR, "run.msg.internal", {"error": type(exc).__name__}
        finally:
            try:
                runs.finish(self.engine, run_id, status, done=done, message=message, params=params or None)
            finally:
                runs.release(self.engine, holder)
        log.info("switch run %d finished: %s, %d of %d hosts", run_id, status, done, len(steps))
        return status
