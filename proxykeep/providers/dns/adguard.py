# SPDX-License-Identifier: GPL-3.0-or-later
"""AdGuard Home (HTTP basic auth). Stage 0 reads only.

Measured against AdGuard Home on the primary instance:
- GET /control/status           -> {version, running, protection_enabled, ...}
- GET /control/rewrite/settings -> {enabled}   (newer versions only; 404 before)
- GET /control/rewrite/list     -> [{domain, answer, enabled}]  (older versions lack enabled)

AdGuard's default `ratelimit: 20` per /24 drops DNS queries silently. ProxyKeep talks to
the HTTP API only, so this does not affect the API, but any later DNS look-ups must be
slowed down and cached.
"""

from __future__ import annotations

import ssl

import httpx

from proxykeep.providers import NOT_FOUND, PROTOCOL, Check, ProviderError, error_check, make_client, request_json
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
            out.append(Rewrite(domain=str(item.get("domain", "")).lower().rstrip("."),
                               answer=str(item.get("answer", "")).strip().lower(),
                               enabled=bool(item.get("enabled", True))))
        return out

    def add(self, rewrite: Rewrite) -> None:
        raise NotImplementedError("writing rewrites arrives with stage 3")

    def delete(self, rewrite: Rewrite) -> None:
        raise NotImplementedError("writing rewrites arrives with stage 3")

    def update(self, old: Rewrite, new: Rewrite) -> None:
        raise NotImplementedError("writing rewrites arrives with stage 3")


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
