# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the domains of the NPM proxy hosts with the DNS rewrites.

The categories come from the maintainer's HomeKeep module, derived there from a real
installation (NPM 2.17.1, AdGuard Home). Rewrites are followed like AdGuard does: an exact
entry wins over a wildcard, the most specific wildcard over a shorter one; an answer that
is a host name is followed further, "A"/"AAAA" hands the query to the upstream server.

From AdGuard's documentation, not measured: several entries for one name answer with all
their addresses, and an entry with a host name (CNAME) wins over address entries; an entry
pointing at itself (`sub.example.org` → `sub.example.org`) is an exception that hands the
name to the upstream server; a host name without a rewrite of its own is resolved
upstream.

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
    "upstream": "muted",         # rewrite hands over to the upstream server (A/AAAA, or itself)
    "external": "info",          # chain leaves the rewrites at a host name; upstream DNS answers
    "loop": "danger",            # chain loops or is too long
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
    hops: tuple[str, ...]        # the answers, in order (several addresses joined by ", ")
    ips: tuple[str, ...]         # the addresses it ends at
    end: str                     # ip, upstream, external, none, loop

    @property
    def ip(self) -> str | None:
        return self.ips[0] if self.ips else None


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
    npm_ip: str | None                   # first of npm_ips, for display
    npm_ips: tuple[str, ...]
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


def norm_ip(text: str) -> str:
    """One spelling per address (2001:db8:0::10 and 2001:db8::10 are the same)."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def matches(name: str, rewrites: Iterable[Rewrite], only_enabled: bool = True) -> list[Rewrite]:
    """The rewrites AdGuard would use for a name: all exact entries, else all entries of
    the longest matching wildcard; in list order."""
    name = name.lower().rstrip(".")
    exact: list[Rewrite] = []
    wild: list[Rewrite] = []
    for rw in rewrites:
        if only_enabled and not rw.enabled:
            continue
        if rw.domain == name:
            exact.append(rw)
        elif rw.domain.startswith("*.") and name.endswith(rw.domain[1:]):
            if not wild or len(rw.domain) > len(wild[0].domain):
                wild = [rw]
            elif len(rw.domain) == len(wild[0].domain):
                wild.append(rw)
    return exact or wild


def rewrite_for(name: str, rewrites: Iterable[Rewrite], only_enabled: bool = True) -> Rewrite | None:
    """The entry that decides for a name: a host-name (CNAME) entry before address entries."""
    found = matches(name, rewrites, only_enabled)
    for rw in found:
        if not is_ip(rw.answer) and rw.answer not in UPSTREAM_ANSWERS:
            return rw
    return found[0] if found else None


def _step(current: str, found: list[Rewrite], hops: list[str], seen: set[str]) -> Chain | str:
    """One level of a chain: a finished Chain, or the next host name to follow."""
    cname = next((rw.answer for rw in found if not is_ip(rw.answer) and rw.answer not in UPSTREAM_ANSWERS), None)
    if cname is not None:
        hops.append(cname)
        if cname == current:
            return Chain(tuple(hops), (), "upstream")             # exception entry: upstream answers
        if cname in seen:
            return Chain(tuple(hops), (), "loop")
        seen.add(cname)
        return cname
    ips = tuple(dict.fromkeys(norm_ip(rw.answer) for rw in found if is_ip(rw.answer)))
    if ips:
        hops.append(", ".join(ips))
        return Chain(tuple(hops), ips, "ip")
    hops.append(found[0].answer)
    return Chain(tuple(hops), (), "upstream")                       # only A/AAAA entries


def follow(name: str, rewrites: list[Rewrite], first: list[Rewrite] | None = None) -> Chain:
    """Follow a name through the rewrites. `first` replaces the entries of the first
    level (to follow one particular rewrite)."""
    hops: list[str] = []
    current = name.lower().rstrip(".")
    seen = {current}
    for level in range(MAX_HOPS):
        found = first if (level == 0 and first is not None) else matches(current, rewrites)
        if not found:
            return Chain(tuple(hops), (), "external" if hops else "none")
        nxt = _step(current, found, hops, seen)
        if isinstance(nxt, Chain):
            return nxt
        current = nxt
    return Chain(tuple(hops), (), "loop")


def compare(hosts: list[ProxyHost], rewrites: list[Rewrite], target: str | None,
            resolve: Callable[[str], tuple[str, ...] | None] | None = None) -> Comparison:
    """`resolve(name)` returns the addresses this container gets (() = not resolvable)
    or None (not checked, e.g. the time budget ran out)."""
    look = resolve or (lambda _name: None)
    npm_ips: tuple[str, ...] = ()
    if target:
        npm_ips = follow(target, rewrites).ips
        if not npm_ips and resolve is not None:
            npm_ips = tuple(norm_ip(a) for a in (look(target) or ()))
    npm_ip = npm_ips[0] if npm_ips else None

    def reaches_npm(chain: Chain) -> bool:
        """The chain ends at NPM: at one of its addresses, or at the rewrite target's
        name whose address comes from upstream (known or not)."""
        if set(chain.ips) & set(npm_ips):
            return True
        return chain.end == "external" and bool(chain.hops) and chain.hops[-1] == target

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
            elif chain.end == "loop":
                cat = "loop"
            elif reaches_npm(chain):
                cat = "ip_direct" if is_ip(rw.answer) else "ok"
            elif chain.end == "external":
                cat = "external" if npm_ip is not None else "unknown_npm"
            elif npm_ip is None:
                cat = "unknown_npm"
            else:
                cat = "bypass"
            # this container resolves IPv4 only: compare only where the chain gives one
            v4 = tuple(ip for ip in chain.ips if ipaddress.ip_address(ip).version == 4)
            rows.append(DomainRow(
                domain=domain, host_id=host.id, host_enabled=host.enabled, category=cat, rewrite=rw, chain=chain,
                resolved=got, differs=bool(v4) and got is not None and not set(v4) & set(got),
                wildcard=rw is not None and rw.domain.startswith("*.")))
    rows.sort(key=lambda r: r.domain)

    others: list[RewriteRow] = []
    for rw in rewrites:
        if rw.domain in npm_names:
            continue
        chain = follow(rw.domain, rewrites, first=[rw])           # each entry with its own answer
        if not rw.enabled:
            cat = "disabled"
        elif rw.domain.startswith("*."):
            cat = "wildcard"
        elif rw.domain == target:
            cat = "target"
        elif chain.end == "loop":
            cat = "loop"
        elif reaches_npm(chain):
            cat = "orphan"
        else:
            cat = "own"
        others.append(RewriteRow(rw.domain, rw.answer, rw.enabled, cat, chain))
    others.sort(key=lambda r: (r.domain, r.answer))

    counts: dict[str, int] = {}
    for item in [*rows, *others]:
        counts[item.category] = counts.get(item.category, 0) + 1
    counts = {c: counts[c] for c in CATEGORIES if c in counts}
    return Comparison(npm_ip=npm_ip, npm_ips=npm_ips, domains=rows, rewrites=others, counts=counts,
                      differs=sum(1 for r in rows if r.differs), resolved=resolve is not None)
