# SPDX-License-Identifier: GPL-3.0-or-later
"""TXT records in the public DNS, for the DNS-01 challenge of an ACME order (stage 4).

A building block of its own: `proxykeep.providers.dns` is about rewrites in the internal DNS
server, this one about the provider that serves the zone to the world. A further provider is
one module with a class like `TxtProvider` and a line in `open_provider`.

What a provider may touch is narrow on purpose. A record is known by its name *and* its value,
and both have the form only a challenge has: the name starts with `_acme-challenge.`, the
value is a SHA-256 digest that depends on the CA's random token and our account key. No other
record can match, so nothing has to be remembered to clean up (an id from the answer would be
lost when the answer is), and a foreign record is never deleted.
"""

from __future__ import annotations

import contextlib
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import httpx

from proxykeep.acme.jws import b64
from proxykeep.config import Settings, verify_context
from proxykeep.providers import READ_TIMEOUT, TIMEOUT, UNREACHABLE, WRITE_TIMEOUT, Check, ProviderError, error_check

NO_ZONE = "no_zone"               # further error kind: the account serves no zone for this name
NAME_RE = re.compile(r"_acme-challenge(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?){2,}")
VALUE_RE = re.compile(r"[A-Za-z0-9_-]{43}")


class TxtError(ProviderError):
    """`code` is the provider's own word for the error (letters and `_` only), or None."""

    def __init__(self, system: str, kind: str, status: int | None = None, code: str | None = None):
        super().__init__(system, kind, status)
        self.code = code


@dataclass(frozen=True)
class Zone:
    id: str
    name: str
    writable: bool = True


class TxtProvider(Protocol):
    name: str

    def __enter__(self) -> TxtProvider: ...

    def __exit__(self, *exc) -> None: ...

    def zones(self) -> list[Zone]: ...

    def count(self, name: str, value: str) -> int:
        """How many visible records there are with exactly this name and value."""

    def add(self, name: str, value: str) -> None:
        """Make sure the record is there; other values at the name stay. After an error it is
        open whether it is, and it may still appear later (a request that arrives after its
        caller gave up): call `remove` for everything that was tried, and once more at the end
        of the order."""

    def remove(self, name: str, value: str) -> int:
        """Delete every record with exactly this name and value; how many there were (0 is
        fine). Can be repeated after an error."""


def check_record(name: str, value: str) -> None:
    """Every method of every provider starts with this."""
    if len(name) > 253 or not NAME_RE.fullmatch(name) or not VALUE_RE.fullmatch(value):
        raise ValueError("not the TXT record of an ACME challenge")


def find_zone(name: str, zones: list[Zone], system: str) -> Zone:
    """The zone that holds a name: the longest one it ends with (or is). If that one cannot be written
    a shorter one is no help, the world would not see a record there."""
    holds = [z for z in zones if name == z.name or name.endswith("." + z.name)]
    longest = max((len(z.name) for z in holds), default=0)
    found = [z for z in holds if len(z.name) == longest and z.writable]
    if len(found) > 1:             # no guess: `remove` could look in the other one than `add`
        raise TxtError(system, NO_ZONE, code="SEVERAL_ZONES")
    if not found:
        raise TxtError(system, NO_ZONE)
    return found[0]


def open_provider(settings: Settings, *, timeout: httpx.Timeout = WRITE_TIMEOUT,
                  transport: httpx.BaseTransport | None = None) -> TxtProvider | None:
    """The provider of ACME_DNS_PROVIDER, None if there is none. A service on the internet is
    checked against the system CAs only: EXTRA_CA_FILE is for systems in the own network, and
    its owner has no business with a key for every public zone."""
    if settings.acme_dns_provider == "ionos":
        from proxykeep.providers.txt.ionos import Ionos
        return Ionos(settings.ionos_api_key, verify=verify_context(None), timeout=timeout,
                     transport=transport)
    return None


def check(settings: Settings, transport: httpx.BaseTransport | None = None) -> list[Check]:
    """The line of the connection test: the key is accepted and there is a zone. Reads only."""
    provider = open_provider(settings, timeout=READ_TIMEOUT, transport=transport)
    if provider is None:
        return [Check("acme", "dns", "warn", "detail.txt.none")]
    with provider:
        try:
            zones = [z for z in provider.zones() if z.writable]
        except TxtError as exc:
            if exc.kind in ("auth", "forbidden"):
                return [Check("acme", "dns", "fail", "detail.txt.refused",
                              {"provider": provider.name, "status": exc.status or ""})]
            return [error_check("acme", "dns", exc)]
    if not zones:
        return [Check("acme", "dns", "warn", "detail.txt.no_zones", {"provider": provider.name})]
    return [Check("acme", "dns", "ok", "detail.txt.zones", {"provider": provider.name, "count": len(zones)})]


@dataclass(frozen=True)
class Step:
    """One call of a trial. `what`: add, look up, delete, gone; `n`: which of the two records."""
    what: str
    n: int
    ok: bool
    ms: int
    error: ProviderError | None = None
    got: object = None
    want: object = None

    def __str__(self) -> str:
        if self.error is not None:
            code = getattr(self.error, "code", None)
            result = str(self.error) + (f" {code}" if code else "")
        else:
            result = "ok" if self.ok else f"got {self.got}, expected {self.want}"
        return f"{'OK' if self.ok else 'FAIL':8} {f'{self.what} {self.n}':16} {result} ({self.ms} ms)"


def trial(provider: TxtProvider, name: str, say: Callable[[Step], None]) -> bool:
    """Two records at one name (what a wildcard and its base name need) added, seen and deleted
    again, with random values. True if all went well and nothing stays behind."""
    values = [b64(secrets.token_bytes(32)) for _ in range(2)]
    ok, silent, sent = True, False, []

    def step(what: str, n: int, call: Callable[[], object], want: object) -> None:
        nonlocal ok, silent
        start = time.monotonic()
        got = error = None
        try:
            got = call()
        except ProviderError as exc:
            error = exc
            silent = silent or exc.kind in (TIMEOUT, UNREACHABLE)
        good = error is None and got == want
        ok = ok and good
        with contextlib.suppress(OSError):       # nobody reads any more (`| head`): clean up all the same
            say(Step(what, n, good, int((time.monotonic() - start) * 1000), error, got, want))

    try:
        for i, value in enumerate(values, 1):
            if silent:                           # every further call would wait as long: only clean up
                break
            sent.append(value)
            step("add", i, lambda v=value: provider.add(name, v), None)
        for i, value in enumerate([] if silent else values, 1):
            step("look up", i, lambda v=value: provider.count(name, v), 1)
    finally:
        for i, value in enumerate(sent, 1):
            step("delete", i, lambda v=value: provider.remove(name, v), 1)
        for i, value in enumerate(sent, 1):
            step("gone", i, lambda v=value: provider.count(name, v), 0)
    return ok
