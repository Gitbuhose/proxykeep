# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the domains of the NPM proxy hosts with the DNS rewrites.

The categories come from the maintainer's HomeKeep module, derived there from a real
installation (NPM 2.17.1, AdGuard Home). Rewrites are followed like AdGuard does: an exact
entry wins over a wildcard, the most specific wildcard over a shorter one; an answer that
is a host name is followed further, "A"/"AAAA" hands the query to the upstream server.

Without a resolver "public" and "missing" cannot be told apart; both are then
`no_rewrite`. Only the DNS page resolves (with a time budget, see proxykeep.resolver).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from proxykeep.providers.dns import Rewrite, is_ip
from proxykeep.providers.npm import ProxyHost

# Order = order of display. Value: badge level (ok, warn, danger, info, muted, target).
CATEGORIES: dict[str, str] = {
    "ok": "ok",                  # rewrite to the rewrite target, chain ends at NPM
    "ip_direct": "warn",         # rewrite names NPM's IP instead of the rewrite target
    "bypass": "info",            # rewrite leads somewhere else, the proxy host is not used inside
    "public": "info",            # no rewrite, resolves to a public address (inside via the WAN IP)
    "missing": "danger",         # no rewrite and no public address
    "no_rewrite": "info",        # no rewrite; public or missing (not resolved)
    "disabled": "muted",         # rewrite exists but is switched off
    "upstream": "muted",         # rewrite hands over to the upstream server (A/AAAA)
    "open": "danger",            # chain ends without an IP address or loops
    "unknown_npm": "muted",      # NPM's address unknown: rewrite target not set or not resolvable
    "target": "target",          # the rewrite target itself
    "orphan": "warn",            # rewrite without proxy host whose chain ends at NPM
    "own": "muted",              # rewrite without proxy host to another address – probably on purpose
    "wildcard": "info",          # wildcard rewrite
}
UPSTREAM_ANSWERS = ("a", "aaaa")
MAX_HOPS = 8


@dataclass(frozen=True)
class Chain:
    hops: tuple[str, ...]        # the answers, in order
    ip: str | None               # the address it ends at
    end: str                     # ip, upstream, open, none, loop


@dataclass(frozen=True)
class DomainRow:
    domain: str
    host_id: int
    host_enabled: bool
    category: str
    rewrite: Rewrite | None
    chain: Chain
    resolved: tuple[str, ...] | None     # what this container gets; None = not checked
    differs: bool                        # the container gets another address than the chain says
    wildcard: bool


@dataclass(frozen=True)
class RewriteRow:
    domain: str
    answer: str
    enabled: bool
    category: str
    chain: Chain


@dataclass(frozen=True)
class Comparison:
    npm_ip: str | None
    domains: list[DomainRow]
    rewrites: list[RewriteRow]           # rewrites without a proxy host
    counts: dict[str, int]               # category -> number, in display order, only > 0
    differs: int
    resolved: bool

    def by_domain(self) -> dict[str, DomainRow]:
        return {r.domain: r for r in self.domains}


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _matches_wildcard(pattern: str, name: str) -> bool:
    return pattern.startswith("*.") and name.endswith(pattern[1:]) and len(name) > len(pattern) - 1


def rewrite_for(name: str, rewrites: Iterable[Rewrite], only_enabled: bool = True) -> Rewrite | None:
    """The rewrite AdGuard would use for a name: exact before wildcard, the longest
    wildcard first; among equals the first in the list."""
    name = name.lower().rstrip(".")
    best: Rewrite | None = None
    for rw in rewrites:
        if only_enabled and not rw.enabled:
            continue
        if rw.domain == name:
            return rw
        if _matches_wildcard(rw.domain, name) and (best is None or len(rw.domain) > len(best.domain)):
            best = rw
    return best


def follow(name: str, rewrites: list[Rewrite]) -> Chain:
    hops: list[str] = []
    current = name.lower().rstrip(".")
    seen = {current}
    for _ in range(MAX_HOPS):
        rw = rewrite_for(current, rewrites)
        if rw is None:
            return Chain(tuple(hops), None, "open" if hops else "none")
        answer = rw.answer
        hops.append(answer)
        if is_ip(answer):
            return Chain(tuple(hops), answer, "ip")
        if answer in UPSTREAM_ANSWERS:
            return Chain(tuple(hops), None, "upstream")
        if answer in seen:
            return Chain(tuple(hops), None, "loop")
        seen.add(answer)
        current = answer
    return Chain(tuple(hops), None, "loop")


def compare(hosts: list[ProxyHost], rewrites: list[Rewrite], target: str | None,
            resolve: Callable[[str], tuple[str, ...] | None] | None = None) -> Comparison:
    """`resolve(name)` returns the addresses this container gets (() = not resolvable)
    or None (not checked, e.g. the time budget ran out)."""
    look = resolve or (lambda _name: None)
    npm_ip = None
    if target:
        npm_ip = follow(target, rewrites).ip
        if npm_ip is None and resolve is not None:
            got = look(target)
            npm_ip = got[0] if got else None

    rows: list[DomainRow] = []
    npm_names: set[str] = set()
    for host in hosts:
        for domain in host.domains:
            npm_names.add(domain)
            rw = rewrite_for(domain, rewrites)
            chain = follow(domain, rewrites)
            got = look(domain) if resolve is not None else None
            if domain == target:
                cat = "target"
            elif rw is None:
                if rewrite_for(domain, rewrites, only_enabled=False) is not None:
                    cat = "disabled"
                elif got is None:
                    cat = "no_rewrite"
                elif got and is_public(got[0]):
                    cat = "public"
                else:
                    cat = "missing"
            elif chain.end == "upstream":
                cat = "upstream"
            elif chain.end in ("open", "loop"):
                cat = "open"
            elif npm_ip is None:
                cat = "unknown_npm"
            elif chain.ip == npm_ip:
                cat = "ip_direct" if is_ip(rw.answer) else "ok"
            else:
                cat = "bypass"
            rows.append(DomainRow(
                domain=domain, host_id=host.id, host_enabled=host.enabled, category=cat, rewrite=rw, chain=chain,
                resolved=got, differs=chain.ip is not None and got is not None and chain.ip not in got,
                wildcard=rw is not None and rw.domain.startswith("*.")))
    rows.sort(key=lambda r: r.domain)

    others: list[RewriteRow] = []
    for rw in rewrites:
        if rw.domain in npm_names:
            continue
        chain = follow(rw.domain, rewrites)
        if rw.domain.startswith("*."):
            cat = "wildcard"
        elif rw.domain == target:
            cat = "target"
        elif not rw.enabled:
            cat = "disabled"
        elif npm_ip is not None and chain.ip == npm_ip:
            cat = "orphan"
        else:
            cat = "own"
        others.append(RewriteRow(rw.domain, rw.answer, rw.enabled, cat, chain))
    others.sort(key=lambda r: (r.domain, r.answer))

    counts: dict[str, int] = {}
    for item in [*rows, *others]:
        counts[item.category] = counts.get(item.category, 0) + 1
    counts = {c: counts[c] for c in CATEGORIES if c in counts}
    return Comparison(npm_ip=npm_ip, domains=rows, rewrites=others, counts=counts,
                      differs=sum(1 for r in rows if r.differs), resolved=resolve is not None)
