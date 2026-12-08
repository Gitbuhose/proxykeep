# SPDX-License-Identifier: GPL-3.0-or-later
"""DNS providers as building blocks. AdGuard Home comes first; Pi-hole and Technitium can
follow without touching the core.

Stages 0 to 2 only read; stage 3 writes (add, delete, update)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class Rewrite:
    """One rewrite. `domain` and `answer` are compared in lower case; `raw_answer` keeps
    the answer as the DNS server stores it, because AdGuard finds the entry to delete or
    update by exactly that spelling (measured on v1.0.2: `NPM.example.org` is not found as
    `npm.example.org`). It takes no part in comparisons."""
    domain: str
    answer: str
    enabled: bool = True
    raw_answer: str | None = field(default=None, compare=False, repr=False)


class DnsProvider(Protocol):
    name: str

    def list(self) -> list[Rewrite]: ...

    def add(self, rewrite: Rewrite) -> None: ...

    def delete(self, rewrite: Rewrite) -> None: ...

    def update(self, old: Rewrite, new: Rewrite) -> None: ...


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def resolve_chain(start: str, rewrites: list[Rewrite], max_hops: int = 8) -> list[str] | None:
    """Follow rewrites from a host name until an IP address: [start, ..., ip], or None
    if the chain ends without an address, hands over to the upstream server, loops, or is
    too long. Same rules as the DNS comparison (proxykeep.dnscheck.follow): disabled
    rewrites are ignored, an exact entry wins over a wildcard."""
    from proxykeep.dnscheck import follow

    chain = follow(start, rewrites)
    if chain.end != "ip" or len(chain.hops) > max_hops:
        return None
    return [start.lower().rstrip("."), *chain.hops]
