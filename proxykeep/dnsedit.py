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
