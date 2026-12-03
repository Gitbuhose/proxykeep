# SPDX-License-Identifier: GPL-3.0-or-later
"""DNS providers as building blocks. AdGuard Home comes first; Pi-hole and Technitium can
follow without touching the core.

Stage 0 only reads. Writing (add, delete, update) arrives with stage 3."""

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
    if the chain ends without an address, loops, or is too long. Disabled rewrites and
    wildcards are ignored; names compare case-insensitively."""
    table: dict[str, str] = {}
    for rw in rewrites:
        d = rw.domain.lower().rstrip(".")
        if rw.enabled and not d.startswith("*") and d not in table:
            table[d] = rw.answer.lower().rstrip(".")
    chain = [start.lower().rstrip(".")]
    while len(chain) <= max_hops:
        nxt = table.get(chain[-1])
        if nxt is None:
            return None
        if nxt in chain:
            return None
        chain.append(nxt)
        if is_ip(nxt):
            return chain
    return None
