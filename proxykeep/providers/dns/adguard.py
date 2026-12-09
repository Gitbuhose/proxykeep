# SPDX-License-Identifier: GPL-3.0-or-later
"""AdGuard Home (HTTP basic auth).

Measured against AdGuard Home on the primary instance:
- GET /control/status           -> {version, running, protection_enabled, ...}
- GET /control/rewrite/settings -> {enabled}   (newer versions only; 404 before)
- GET /control/rewrite/list     -> [{domain, answer, enabled}]  (older versions lack enabled)

Writing, measured on v1.0.2 (2026-12-08); every answer is an empty 200, requests must be
`application/json`:
- POST /control/rewrite/add {domain, answer, enabled}: appends without looking for an equal
  entry (two adds give two entries); the domain is stored in lower case without a trailing
  dot, the answer as sent; an answer that is neither an address, `A`/`AAAA` nor a host name
  is a 400.
- POST /control/rewrite/delete {domain, answer}: removes *every* entry with exactly that
  domain and answer (the request is not normalised) and answers 200 also when none matched.
- PUT /control/rewrite/update {target, update}: replaces the first entry equal to target
  (same comparison) in place; without `enabled` in update the old value stays; 400 "target
  rule not found" otherwise.
So callers check the list before and after a write (see dnsedit).

AdGuard's default `ratelimit: 20` per /24 drops DNS queries silently. ProxyKeep talks to
the HTTP API only, so this does not affect the API, but any later DNS look-ups must be
slowed down and cached.
"""

from __future__ import annotations

import ssl

import httpx

from proxykeep.providers import (
    NOT_FOUND,
    PROTOCOL,
    Check,
    ProviderError,
    error_check,
    make_client,
    request_done,
    request_json,
)
from proxykeep.providers.dns import Rewrite, resolve_chain

SYSTEM = "adguard"


class AdGuard:
    name = "adguard"

    def __init__(self, base_url: str, user: str, password: str, *, verify: bool | ssl.SSLContext = True,
                 timeout: float = 10.0, transport: httpx.BaseTransport | None = None):
        self._http = make_client(base_url, verify=verify, timeout=timeout, transport=transport,
                                 auth=httpx.BasicAuth(user, password))

    def __enter__(self) -> AdGuard:
        return self

    def __exit__(self, *exc) -> None:
        self._http.close()

    def status(self) -> tuple[dict, int]:
        data, ms = request_json(self._http, SYSTEM, "GET", "/control/status")
        if not isinstance(data, dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return data, ms

    def rewrites_enabled(self) -> bool | None:
        """Global switch for rewrites; None if this AdGuard version does not have it."""
        try:
            data, _ = request_json(self._http, SYSTEM, "GET", "/control/rewrite/settings")
        except ProviderError as exc:
            if exc.kind == NOT_FOUND:
                return None
            raise
        if not isinstance(data, dict) or "enabled" not in data:
            return None
        return bool(data["enabled"])

    def list(self) -> list[Rewrite]:
        data, _ = request_json(self._http, SYSTEM, "GET", "/control/rewrite/list")
        if not isinstance(data, list):
            raise ProviderError(SYSTEM, PROTOCOL)
        out = []
        for item in data:
            if not isinstance(item, dict):
                raise ProviderError(SYSTEM, PROTOCOL)
            answer = str(item.get("answer", ""))
            out.append(Rewrite(domain=str(item.get("domain", "")).lower().rstrip("."),
                               answer=answer.strip().lower(), enabled=bool(item.get("enabled", True)),
                               raw_answer=answer))
        return out

    @staticmethod
    def _target(rewrite: Rewrite) -> dict:
        """The entry as AdGuard stores it: domain in lower case, answer as listed."""
        answer = rewrite.answer if rewrite.raw_answer is None else rewrite.raw_answer
        return {"domain": rewrite.domain, "answer": answer}

    def add(self, rewrite: Rewrite) -> None:
        """Adds the entry as given; an entry put back by an undo keeps its old spelling."""
        request_done(self._http, SYSTEM, "POST", "/control/rewrite/add",
                     json={**self._target(rewrite), "enabled": rewrite.enabled})

    def delete(self, rewrite: Rewrite) -> None:
        """Removes every entry with this domain and answer (AdGuard's rule)."""
        request_done(self._http, SYSTEM, "POST", "/control/rewrite/delete", json=self._target(rewrite))

    def update(self, old: Rewrite, new: Rewrite) -> None:
        request_done(self._http, SYSTEM, "PUT", "/control/rewrite/update",
                     json={"target": self._target(old),
                           "update": {"domain": new.domain, "answer": new.answer, "enabled": new.enabled}})


def check(base_url: str, user: str, password: str, rewrite_target: str | None, *, verify: bool | ssl.SSLContext = True,
          transport: httpx.BaseTransport | None = None) -> list[Check]:
    out: list[Check] = []
    with AdGuard(base_url, user, password, verify=verify, transport=transport) as ag:
        try:
            st, ms = ag.status()
        except ProviderError as exc:
            out.append(error_check("dns", "reachable", exc))
            return out
        version = str(st.get("version") or "?")[:40]
        if st.get("running"):
            out.append(Check("dns", "reachable", "ok", "detail.dns.version", {"version": version, "ms": ms}))
        else:
            out.append(Check("dns", "reachable", "warn", "detail.dns.not_running", {"version": version}))
        try:
            enabled = ag.rewrites_enabled()
            rewrites = ag.list()
        except ProviderError as exc:
            out.append(error_check("dns", "rewrites", exc))
            return out
        if enabled is None:
            out.append(Check("dns", "rewrites", "unknown", "detail.dns.switch_unknown", {"count": len(rewrites)}))
        elif enabled:
            out.append(Check("dns", "rewrites", "ok", "detail.dns.rewrites", {"count": len(rewrites)}))
        else:
            out.append(Check("dns", "rewrites", "warn", "detail.dns.switch_off", {"count": len(rewrites)}))
        if rewrite_target:
            chain = resolve_chain(rewrite_target, rewrites)
            if chain:
                out.append(Check("dns", "target", "ok", "detail.dns.target", {"chain": " → ".join(chain)}))
            else:
                out.append(Check("dns", "target", "warn", "detail.dns.target_missing", {"target": rewrite_target}))
    return out
