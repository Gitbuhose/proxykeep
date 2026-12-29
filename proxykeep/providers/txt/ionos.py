# SPDX-License-Identifier: GPL-3.0-or-later
"""IONOS (hosting), DNS API v1, after the provider's own OpenAPI description (1.0.1):

- header `X-API-Key: <public prefix>.<secret>`; the key reaches every zone of the account.
- GET  /v1/zones -> [{id, name, type}], type NATIVE or SLAVE
- GET  /v1/zones/{id}?recordName=&recordType=TXT -> {id, name, type, records: [{id, name, type,
  content, disabled, ...}]}
- POST /v1/zones/{id}/records with an *array* of records -> 201
- DELETE /v1/zones/{id}/records/{id} -> 200, or 404 RECORD_NOT_FOUND
- Errors are arrays of {code, message}.

Never used: PATCH /v1/zones/{id} (replaces all records of the same name and type) and PUT
(replaces the whole zone).

Not in the description, and to be measured on a real account with `proxykeep acme-dns-test`:
that a POST leaves other values at the name alone, and how the content of a TXT record comes
back (other clients of this API expect double quotes, so both spellings are taken).

The filter of the second request only makes the answer shorter; names, types and values are
compared here again before anything is deleted.
"""

from __future__ import annotations

import re
import ssl

import httpx

from proxykeep.providers import (
    HTTP,
    NOT_FOUND,
    PROTOCOL,
    TIMEOUT,
    UNREACHABLE,
    ProviderError,
    check_status,
    decode_json,
    exchange,
    make_client,
)
from proxykeep.providers.txt import TxtError, Zone, check_record, find_zone

SYSTEM = "ionos"
BASE_URL = "https://api.hosting.ionos.com/dns"
TTL = 60                          # seconds; the record lives for minutes, a new try must be seen soon
ID_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
CODE_RE = re.compile(r"[A-Z][A-Z_]{0,59}")


def _code(resp: httpx.Response) -> str | None:
    """The first error code of an answer; nothing else of the body leaves this module."""
    try:
        data = decode_json(resp, SYSTEM)
    except ProviderError:
        return None
    code = data[0].get("code") if isinstance(data, list) and data and isinstance(data[0], dict) else None
    return code if isinstance(code, str) and CODE_RE.fullmatch(code) else None


def _id(item: dict) -> str:
    """An id from an answer, fit for the path of the next request."""
    value = item.get("id")
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise TxtError(SYSTEM, PROTOCOL)
    return value


def _name(item: dict) -> str:
    return str(item.get("name", "")).lower().rstrip(".")


def _objects(data: object) -> list[dict]:
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise TxtError(SYSTEM, PROTOCOL)
    return data


class Ionos:
    name = "IONOS"

    def __init__(self, api_key: str, *, verify: bool | ssl.SSLContext = True, timeout: float | httpx.Timeout = 10.0,
                 transport: httpx.BaseTransport | None = None):
        def with_key(request: httpx.Request) -> httpx.Request:
            request.headers["X-API-Key"] = api_key
            return request
        self._http = make_client(BASE_URL, verify=verify, timeout=timeout, transport=transport, auth=with_key)
        self._zones: list[Zone] | None = None

    def __enter__(self) -> Ionos:
        return self

    def __exit__(self, *exc) -> None:
        self._http.close()

    def _call(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            resp, _ms = exchange(self._http, SYSTEM, method, path, **kw)
        except ProviderError as exc:
            raise TxtError(SYSTEM, exc.kind, exc.status) from None
        try:
            check_status(resp, SYSTEM)
        except ProviderError as exc:
            raise TxtError(SYSTEM, exc.kind, exc.status, _code(resp)) from None
        return resp

    def _json(self, path: str, **kw):
        resp = self._call("GET", path, **kw)
        try:
            return decode_json(resp, SYSTEM)
        except ProviderError as exc:
            raise TxtError(SYSTEM, exc.kind, exc.status) from None

    def zones(self) -> list[Zone]:
        """Asked once per client (a client lives for one step of an order)."""
        if self._zones is None:
            self._zones = [Zone(_id(z), _name(z), z.get("type", "NATIVE") == "NATIVE")
                           for z in _objects(self._json("/v1/zones")) if _name(z)]
        return self._zones

    def _find(self, zone: Zone, name: str, value: str) -> list[dict]:
        """The records with exactly this name and value, disabled ones too."""
        data = self._json(f"/v1/zones/{zone.id}", params={"recordName": name, "recordType": "TXT"})
        if not isinstance(data, dict) or data.get("id") != zone.id:       # "nothing there" must be an answer
            raise TxtError(SYSTEM, PROTOCOL)
        records = data.get("records")                       # an empty list may be left out
        records = [] if records is None else _objects(records)
        return [r for r in records if r.get("type") == "TXT" and _name(r) == name
                and r.get("content") in (value, f'"{value}"')]

    def count(self, name: str, value: str) -> int:
        check_record(name, value)
        records = self._find(find_zone(name, self.zones(), SYSTEM), name, value)
        return sum(1 for r in records if not r.get("disabled"))

    def add(self, name: str, value: str) -> None:
        if self.count(name, value):
            return
        zone = find_zone(name, self.zones(), SYSTEM)
        record = {"name": name, "type": "TXT", "content": value, "ttl": TTL, "prio": 0, "disabled": False}
        try:
            self._call("POST", f"/v1/zones/{zone.id}/records", json=[record])
        except TxtError as exc:
            if exc.kind not in (TIMEOUT, UNREACHABLE, PROTOCOL, HTTP):
                raise
            try:                                   # the answer may be lost and the record there
                there = self.count(name, value)
            except TxtError:
                there = 0
            if not there:
                raise exc from None

    def remove(self, name: str, value: str) -> int:
        check_record(name, value)
        zone = find_zone(name, self.zones(), SYSTEM)
        ids = [_id(r) for r in self._find(zone, name, value)]
        failed = None
        for record in ids:
            try:
                self._call("DELETE", f"/v1/zones/{zone.id}/records/{record}")
            except TxtError as exc:
                if (exc.kind, exc.code) != (NOT_FOUND, "RECORD_NOT_FOUND"):    # that one is already gone
                    failed = failed or exc                                      # still try the others
        if failed is not None:
            raise failed
        return len(ids)
