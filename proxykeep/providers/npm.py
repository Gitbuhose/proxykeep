# SPDX-License-Identifier: GPL-3.0-or-later
"""Nginx Proxy Manager API client (stage 0: version, sign-in, own user and permissions).

Measured against NPM 2.17.1:
- GET  /api/            -> {status, setup, version: {major, minor, revision}}, no sign-in
- POST /api/tokens      {identity, secret} -> {token, expires}; accounts with two-factor
                        sign-in answer with requires_2fa instead of a token
- GET  /api/users/me?expand=permissions -> {id, name, email, roles, permissions: {...}}
  Without expand the permissions are missing. A non-admin user needs visibility "all"
  and "manage" on proxy hosts and certificates.
"""

from __future__ import annotations

import httpx

from proxykeep.providers import PROTOCOL, TWO_FACTOR, Check, ProviderError, error_check, make_client, request_json

SYSTEM = "npm"
NEEDED = {"visibility": "all", "proxy_hosts": "manage", "certificates": "manage"}


class NpmClient:
    def __init__(self, base_url: str, user: str, password: str, *, verify: bool = True, timeout: float = 10.0,
                 transport: httpx.BaseTransport | None = None):
        self._user = user
        self._password = password
        self._token: str | None = None
        self._http = make_client(base_url, verify=verify, timeout=timeout, transport=transport)

    def __enter__(self) -> NpmClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._token = None
        self._http.close()

    def info(self) -> tuple[dict, int]:
        data, ms = request_json(self._http, SYSTEM, "GET", "/api/")
        if not isinstance(data, dict) or not isinstance(data.get("version"), dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return data, ms

    def login(self) -> int:
        data, ms = request_json(self._http, SYSTEM, "POST", "/api/tokens",
                                json={"identity": self._user, "secret": self._password})
        if isinstance(data, dict) and data.get("requires_2fa"):
            raise ProviderError(SYSTEM, TWO_FACTOR)
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise ProviderError(SYSTEM, PROTOCOL)
        self._token = token
        return ms

    def _get(self, path: str):
        if self._token is None:
            self.login()
        data, _ = request_json(self._http, SYSTEM, "GET", path, headers={"Authorization": f"Bearer {self._token}"})
        return data

    def me(self) -> dict:
        data = self._get("/api/users/me?expand=permissions")
        if not isinstance(data, dict):
            raise ProviderError(SYSTEM, PROTOCOL)
        return data


def version_text(info: dict) -> str:
    v = info.get("version") or {}
    return f"{v.get('major', 0)}.{v.get('minor', 0)}.{v.get('revision', 0)}"


def check(base_url: str, user: str, password: str, *, verify: bool = True,
          transport: httpx.BaseTransport | None = None) -> list[Check]:
    out: list[Check] = []
    with NpmClient(base_url, user, password, verify=verify, transport=transport) as npm:
        try:
            info, ms = npm.info()
            out.append(Check("npm", "reachable", "ok", "detail.npm.version", {"version": version_text(info), "ms": ms}))
        except ProviderError as exc:
            out.append(error_check("npm", "reachable", exc))
            return out
        try:
            ms = npm.login()
            out.append(Check("npm", "login", "ok", "detail.npm.login", {"ms": ms}))
        except ProviderError as exc:
            out.append(error_check("npm", "login", exc))
            return out
        try:
            me = npm.me()
        except ProviderError as exc:
            out.append(error_check("npm", "user", exc))
            return out
        name = str(me.get("name") or me.get("nickname") or "?")[:80]
        roles = me.get("roles") if isinstance(me.get("roles"), list) else []
        is_admin = "admin" in roles
        out.append(Check("npm", "user", "warn" if is_admin else "ok",
                         "detail.npm.user_admin" if is_admin else "detail.npm.user", {"name": name}))
        perm = me.get("permissions")
        if is_admin:
            out.append(Check("npm", "permissions", "ok", "detail.npm.perm_admin"))
        elif isinstance(perm, dict):
            missing = [f"{k}={perm.get(k, '?')}" for k, want in NEEDED.items() if perm.get(k) != want]
            if missing:
                out.append(Check("npm", "permissions", "warn", "detail.npm.perm_missing",
                                 {"missing": ", ".join(missing)}))
            else:
                out.append(Check("npm", "permissions", "ok", "detail.npm.perm_ok"))
        else:
            out.append(Check("npm", "permissions", "unknown", "detail.npm.perm_unknown"))
    return out
