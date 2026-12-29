# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for the IONOS DNS API, shaped after the provider's OpenAPI description (see
proxykeep/providers/txt/ionos.py; the real API has not been measured by a test yet)."""

from __future__ import annotations

import itertools
import json
import uuid

import httpx

KEY = "public-prefix.secret-part-1"


def error(status: int, code: str) -> httpx.Response:
    return httpx.Response(status, json=[{"code": code, "message": "a message nobody should see"}])


class FakeIonos:
    def __init__(self, *zones: str, filtering: bool = True):
        self.zones = {str(uuid.uuid5(uuid.NAMESPACE_DNS, z)): {"name": z, "type": "NATIVE", "records": []}
                      for z in zones or ("example.org",)}
        self.filtering = filtering              # False: hands out all records, whatever was asked for
        self.calls: list[str] = []
        self.hook = None                        # callable(request) -> httpx.Response or None, before the work
        self.lose = 0                           # do the work of this many writes, but lose the answer
        self.changed = lambda name, values: None      # told the TXT values of a name after every write
        self._ids = itertools.count(1)
        for zone in self.zones.values():
            self.put(zone["name"], "@", "A", "192.0.2.10")
            self.put(zone["name"], "@", "TXT", '"v=spf1 -all"')

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def zone(self, name: str) -> dict:
        return next(z for z in self.zones.values() if z["name"] == name)

    def put(self, zone: str, host: str, kind: str, content: str, **more) -> dict:
        record = {"id": str(uuid.UUID(int=next(self._ids))), "name": zone if host == "@" else f"{host}.{zone}",
                  "rootName": zone, "type": kind, "content": content, "ttl": 3600, "prio": 0, "disabled": False,
                  "changeDate": "2026-12-01T12:00:00.000Z", **more}
        self.zone(zone)["records"].append(record)
        return record

    def values(self, name: str) -> list[str]:
        return [r["content"].strip('"') for z in self.zones.values() for r in z["records"]
                if r["name"] == name and r["type"] == "TXT"]

    def handle(self, request: httpx.Request) -> httpx.Response:
        assert str(request.url).startswith("https://api.hosting.ionos.com/dns/v1/")
        path = request.url.path.removeprefix("/dns/v1")
        self.calls.append(f"{request.method} {path}")
        if self.hook is not None and (answer := self.hook(request)) is not None:
            return answer
        if request.headers.get("X-API-Key") != KEY:
            return error(401, "UNAUTHORIZED")
        answer = self.route(request, path.strip("/").split("/"))
        if request.method != "GET" and self.lose:
            self.lose -= 1
            raise httpx.ReadTimeout("lost", request=request)
        return answer

    def route(self, request: httpx.Request, parts: list[str]) -> httpx.Response:
        if request.method == "GET" and parts == ["zones"]:
            return httpx.Response(200, json=[{"id": i, "name": z["name"], "type": z["type"]}
                                             for i, z in self.zones.items()])
        zone = self.zones.get(parts[1])
        if zone is None:
            return error(404, "ZONE_NOT_FOUND")
        if request.method == "GET" and len(parts) == 2:
            asked = request.url.params
            records = [r for r in zone["records"] if not self.filtering
                       or (r["name"] == asked["recordName"] and r["type"] == asked["recordType"])]
            return httpx.Response(200, json={"id": parts[1], "name": zone["name"], "type": zone["type"],
                                             "records": records})
        if request.method == "POST" and parts[2:] == ["records"]:
            made = []
            for r in json.loads(request.content):
                assert set(r) == {"name", "type", "content", "ttl", "prio", "disabled"}
                assert r["name"] == zone["name"] or r["name"].endswith("." + zone["name"])
                made.append(self.put(zone["name"], "", r["type"], f'"{r["content"]}"', name=r["name"],
                                     ttl=r["ttl"], disabled=r["disabled"]))
                self.changed(r["name"], self.values(r["name"]))
            return httpx.Response(201, json=made)
        if request.method == "DELETE" and parts[2] == "records" and len(parts) == 4:
            for r in zone["records"]:
                if r["id"] == parts[3]:
                    zone["records"].remove(r)
                    self.changed(r["name"], self.values(r["name"]))
                    return httpx.Response(200)
            return error(404, "RECORD_NOT_FOUND")
        raise AssertionError(f"never to be used: {request.method} {request.url.path}")
