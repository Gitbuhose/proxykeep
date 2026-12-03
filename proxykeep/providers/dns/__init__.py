# SPDX-License-Identifier: GPL-3.0-or-later
"""DNS providers as building blocks. AdGuard Home comes first; Pi-hole and Technitium can
follow without touching the core.

Stages 0 and 1 only read. Writing (add, delete, update) arrives with stage 3."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Rewrite:
    domain: str
    answer: str
    enabled: bool = True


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
