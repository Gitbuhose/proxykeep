# SPDX-License-Identifier: GPL-3.0-or-later
"""Changing DNS rewrites (stage 3).

AdGuard's write endpoints do not guard against much (measured on v1.0.2, see
proxykeep.providers.dns.adguard): an add appends even an equal entry, a delete takes every
equal entry and answers 200 when none matched, entries have no id. So every change here
reads the list first, decides on that, writes once and reads the list again to confirm.
Writes run one at a time per process (`LOCK`), so a double click cannot add an entry
twice; a change by someone else between our read and our write cannot be excluded, the
read afterwards shows it.

Rewrites ProxyKeep writes always answer with the rewrite target's host name, never an
address, and only for exact names (never wildcards).
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import Engine

from proxykeep import changes, dnscheck
from proxykeep.providers import ProviderError
from proxykeep.providers.dns import Rewrite
from proxykeep.providers.dns.adguard import AdGuard
from proxykeep.providers.npm import ProxyHost

LOCK = threading.Lock()

# outcomes of `add_for_host`
ADDED, PRESENT, COVERED, CONFLICT, FAILED = "added", "present", "covered", "conflict", "failed"


@dataclass(frozen=True)
class Outcome:
    name: str
    result: str                     # one of the outcomes above
    change_id: int | None = None    # log row, only when something was written or tried
    error: ProviderError | None = None


def _probe_host(name: str) -> ProxyHost:
    """A stand-in proxy host carrying one name, to ask the comparison what it would say."""
    return ProxyHost(id=0, enabled=True, domains=(name,), forward_scheme="http", forward_host="", forward_port=0,
                     certificate_id=0, ssl_forced=False, http2=False, hsts=False, websocket=False,
                     block_exploits=False, caching=False, access_list_id=0, access_list_name=None,
                     nginx_online=None, advanced_config=False, locations=0)


def plan_for_name(name: str, rewrites: list[Rewrite], target: str) -> str:
    """What adding `name → target` would do with this list: PRESENT (that entry is there
    and on), COVERED (no own entry, but the name already reaches NPM, e.g. through a
    wildcard), CONFLICT (an own entry with another answer, or switched off – left alone,
    the comparison offers the repair), else ADDED."""
    exact = [r for r in rewrites if r.domain == name]
    if any(r.answer == target and r.enabled for r in exact):
        return PRESENT
    if exact:
        return CONFLICT
    cmp = dnscheck.compare([_probe_host(name)], rewrites, target)
    if cmp.domains and cmp.domains[0].category == "ok":
        return COVERED
    return ADDED


def count(rewrites: list[Rewrite], name: str, answer: str) -> int:
    return sum(1 for r in rewrites if r.domain == name and r.answer == answer)


def add_for_host(engine: Engine, open_dns: Callable[[], AdGuard], name: str, target: str, actor: str, *,
                 parent_id: int | None) -> Outcome:
    """Add `name → target` unless the list makes it unnecessary or would be overridden;
    one log row when something is written."""
    with LOCK, open_dns() as dns:
        try:
            before = dns.list()
        except ProviderError as exc:
            return Outcome(name, FAILED, error=exc)
        plan = plan_for_name(name, before, target)
        if plan != ADDED:
            return Outcome(name, plan)
        entry = {"domain": name, "answer": target, "enabled": True}
        cid = changes.start(engine, kind=changes.REWRITE_ADD, subject=name, actor=actor, after=entry,
                            parent_id=parent_id)
        try:
            dns.add(Rewrite(name, target, True))
            after = dns.list()
        except ProviderError as exc:
            changes.finish(engine, cid, changes.ERROR, message=f"err.{exc.kind}",
                           params={"system": exc.system, "status": exc.status or ""})
            return Outcome(name, FAILED, cid, exc)
        if count(after, name, target) != 1:
            changes.finish(engine, cid, changes.ERROR, message="change.msg.not_confirmed",
                           params={"found": count(after, name, target)})
            return Outcome(name, FAILED, cid)
        changes.finish(engine, cid, changes.OK)
        return Outcome(name, ADDED, cid)


# --- buttons in the comparison (stage 3) --------------------------------------------------

ADD, POINT, ENABLE, DELETE = "add", "point", "enable", "delete"
OPS = (ADD, POINT, ENABLE, DELETE)
# the finding a button belongs to: only these repairs are offered and accepted
ADD_FOR = ("missing", "no_rewrite", "public")
KIND = {ADD: changes.REWRITE_ADD, POINT: changes.REWRITE_UPDATE, ENABLE: changes.REWRITE_UPDATE,
        DELETE: changes.REWRITE_DELETE}


@dataclass(frozen=True)
class Plan:
    op: str
    domain: str
    before: Rewrite | None          # the entry as it is now (None for add)
    after: Rewrite | None           # the entry afterwards (None for delete)
    equal: int = 1                  # entries equal to `before` (a delete takes them all)
    category: str | None = None     # the comparison's finding now ...
    category_after: str | None = None   # ... and with the change


def _state(rw: Rewrite | None) -> dict | None:
    if rw is None:
        return None
    return {"domain": rw.domain, "answer": rw.raw_answer if rw.raw_answer is not None else rw.answer,
            "enabled": rw.enabled}


def _raw(rw: Rewrite) -> str:
    return rw.raw_answer if rw.raw_answer is not None else rw.answer


def _equal(rewrites: list[Rewrite], rw: Rewrite) -> list[Rewrite]:
    """The entries AdGuard treats as equal to `rw` when it deletes or updates: same domain
    and the answer in the same spelling (measured)."""
    return [r for r in rewrites if r.domain == rw.domain and _raw(r) == _raw(rw)]


def _apply_local(rewrites: list[Rewrite], plan: Plan) -> list[Rewrite]:
    """The list as it will be after the change, for the preview's finding."""
    out = list(rewrites)
    if plan.before is not None:
        drop = _equal(out, plan.before)
        if plan.op != DELETE:
            drop = drop[:1]                     # an update replaces the first equal entry only
        out = [r for r in out if not any(r is d for d in drop)]
    if plan.after is not None:
        out.append(plan.after)
    return out


def _category(domain: str, hosts: list[ProxyHost], rewrites: list[Rewrite], target: str,
              resolve=None) -> str | None:
    cmp = dnscheck.compare(hosts, rewrites, target, resolve=resolve)
    row = cmp.by_domain().get(domain)
    if row is not None:
        return row.category
    return next((r.category for r in cmp.rewrites if r.domain == domain), None)


def plan(op: str, domain: str, answer: str, rewrites: list[Rewrite], hosts: list[ProxyHost],
         target: str | None, resolve=None) -> Plan | str:
    """What a button would do with the list as it is now, or the translation key of why it
    is not offered (any more). Decided by the comparison's findings, so only the repairs of
    the table in docs/design.md go through, whatever a form sends. `resolve` (the resolver's
    cache, never waiting) only sharpens the finding shown, e.g. `public`."""
    if not target:
        return "dnsedit.err.no_target"
    domain = domain.strip().lower().rstrip(".")
    answer = answer.strip().lower()
    if op not in OPS or not domain or len(domain) > 253:
        return "dnsedit.err.unknown"
    if domain.startswith("*.") or "*" in domain:
        return "dnsedit.err.wildcard"              # ProxyKeep never writes or changes a wildcard entry
    cmp = dnscheck.compare(hosts, rewrites, target, resolve=resolve)
    host_row = cmp.by_domain().get(domain)
    if op == ADD:
        if host_row is None or host_row.category not in ADD_FOR:
            return "dnsedit.err.changed"
        p = Plan(op, domain, None, Rewrite(domain, target, True), 0, host_row.category)
    elif op == POINT:
        if host_row is None or host_row.category != "ip_direct":
            return "dnsedit.err.changed"
        # the exact entry that names one of NPM's addresses (a wildcard entry is never changed
        # from one name; of several address entries, NPM's is the one replaced)
        npm = set(cmp.npm_ips)
        rw = next((r for r in rewrites if r.domain == domain and r.enabled and dnscheck.is_ip(r.answer)
                   and dnscheck.norm_ip(r.answer) in npm), None)
        if rw is None:
            return "dnsedit.err.changed"
        p = Plan(op, domain, rw, Rewrite(domain, target, rw.enabled), len(_equal(rewrites, rw)), host_row.category)
    elif op == ENABLE:
        if host_row is None or host_row.category != "disabled":
            return "dnsedit.err.changed"
        off = [r for r in rewrites if r.domain == domain and not r.enabled and r.answer == answer]
        if not off:
            return "dnsedit.err.changed"
        rw = off[0]
        p = Plan(op, domain, rw, Rewrite(domain, rw.answer, True, raw_answer=rw.raw_answer),
                 len(_equal(rewrites, rw)), host_row.category)
    else:   # DELETE: an orphan rewrite (no proxy host, chain ends at NPM)
        row = next((r for r in cmp.rewrites if r.domain == domain and r.answer == answer), None)
        if host_row is not None or row is None or row.category != "orphan":
            return "dnsedit.err.changed"
        rw = next(r for r in rewrites if r.domain == domain and r.answer == answer and r.enabled)
        p = Plan(op, domain, rw, None, len(_equal(rewrites, rw)), row.category)
    after = _category(domain, hosts, _apply_local(rewrites, p), target, resolve)
    return Plan(p.op, p.domain, p.before, p.after, p.equal, p.category, after)


@dataclass(frozen=True)
class Done:
    ok: bool
    change_id: int | None = None
    error: str | None = None          # translation key when nothing was written


def _exact(rewrites: list[Rewrite], rw: Rewrite) -> int:
    return sum(1 for r in rewrites if r.domain == rw.domain and _raw(r) == _raw(rw) and r.enabled == rw.enabled)


def _confirmed(before_list: list[Rewrite], after_list: list[Rewrite], p: Plan) -> bool:
    """The list afterwards shows exactly the change: a delete leaves no entry with that
    domain and answer (AdGuard takes all of them); an add gives one more of the new entry;
    an update replaces one old entry in place by the new one."""
    if p.op == DELETE:
        return not _equal(after_list, p.before)
    if _exact(after_list, p.after) != _exact(before_list, p.after) + 1:
        return False
    return p.op == ADD or _exact(after_list, p.before) == _exact(before_list, p.before) - 1


def _write(dns: AdGuard, p: Plan) -> None:
    if p.op == ADD:
        dns.add(p.after)
    elif p.op == DELETE:
        dns.delete(p.before)
    else:
        dns.update(p.before, p.after)


def _execute(engine: Engine, dns: AdGuard, p: Plan, before: list[Rewrite], actor: str, params: dict) -> Done:
    cid = changes.start(engine, kind=KIND[p.op], subject=p.domain, actor=actor, before=_state(p.before),
                        after=_state(p.after), params={"op": p.op, "equal": p.equal, **params})
    try:
        _write(dns, p)
        after_list = dns.list()
    except ProviderError as exc:
        changes.finish(engine, cid, changes.ERROR, message=f"err.{exc.kind}",
                       params={"system": exc.system, "status": exc.status or ""})
        return Done(False, cid)
    if not _confirmed(before, after_list, p):
        changes.finish(engine, cid, changes.ERROR, message="change.msg.not_confirmed",
                       params={"found": len([r for r in after_list if r.domain == p.domain])})
        return Done(False, cid)
    changes.finish(engine, cid, changes.OK)
    return Done(True, cid)


def fingerprint(p: Plan) -> str:
    """What a confirmation page showed, as a short value for its form: the POST plans again
    on the live list and refuses if this differs."""
    import hashlib
    import json
    text = json.dumps([p.op, _state(p.before), _state(p.after), p.equal], sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:32]


def run_plan(engine: Engine, open_dns: Callable[[], AdGuard], op: str, domain: str, answer: str,
             hosts: list[ProxyHost], target: str | None, actor: str, *, expect: str | None,
             resolve=None) -> Done:
    """Read the list, plan again (the page may be old), write once, read again, log.
    `expect`: the plan the confirmation page showed – refused if the live one differs."""
    with LOCK, open_dns() as dns:
        try:
            before = dns.list()
        except ProviderError as exc:
            return Done(False, error=f"err.{exc.kind}")
        p = plan(op, domain, answer, before, hosts, target, resolve)
        if isinstance(p, str):
            return Done(False, error=p)
        if expect is not None and fingerprint(p) != expect:
            return Done(False, error="dnsedit.err.changed")
        return _execute(engine, dns, p, before, actor, {})


# --- undo of a logged rewrite change ---------------------------------------------------------

def _from_state(state: dict | None) -> Rewrite | None:
    if not state or not isinstance(state.get("domain"), str) or not isinstance(state.get("answer"), str):
        return None
    raw = state["answer"]
    return Rewrite(state["domain"].lower(), raw.strip().lower(), bool(state.get("enabled", True)), raw_answer=raw)


def _live(rewrites: list[Rewrite], rw: Rewrite) -> Rewrite | None:
    return next((r for r in rewrites if r.domain == rw.domain and r.answer == rw.answer and r.enabled == rw.enabled),
                None)


def undo_plan(change: changes.Change, rewrites: list[Rewrite]) -> Plan | str:
    """The change that takes a logged rewrite change back, checked against the live list:
    an added entry must still be there (it is deleted), a deleted one must not be there
    again (it is added back, in its old spelling), an updated one must still be in its new
    form (it is put back). No finding decides here: the log row says what ProxyKeep did."""
    if change.status != changes.OK or change.params.get("undone_by"):
        return "revert.err.not_open"
    before, after = _from_state(change.before), _from_state(change.after)
    if change.kind == changes.REWRITE_ADD and after is not None:
        live = _live(rewrites, after)
        if live is None:
            return "revert.err.gone"
        return Plan(DELETE, live.domain, live, None, len(_equal(rewrites, live)))
    if change.kind == changes.REWRITE_DELETE and before is not None:
        if _equal(rewrites, before):
            return "revert.err.present"
        return Plan(ADD, before.domain, None, before, 0)
    if change.kind == changes.REWRITE_UPDATE and before is not None and after is not None:
        live = _live(rewrites, after)
        if live is None:
            return "revert.err.gone"
        return Plan(POINT, live.domain, live, before, len(_equal(rewrites, live)))
    return "revert.err.not_open"


def run_undo(engine: Engine, open_dns: Callable[[], AdGuard], change: changes.Change, actor: str, *,
             expect: str | None) -> Done:
    with LOCK, open_dns() as dns:
        try:
            before = dns.list()
        except ProviderError as exc:
            return Done(False, error=f"err.{exc.kind}")
        p = undo_plan(change, before)
        if isinstance(p, str):
            return Done(False, error=p)
        if expect is not None and fingerprint(p) != expect:
            return Done(False, error="dnsedit.err.changed")
        done = _execute(engine, dns, p, before, actor, {"undo_of": change.id})
    if done.ok:
        changes.merge_params(engine, change.id, {"undone_by": done.change_id})
    return done
