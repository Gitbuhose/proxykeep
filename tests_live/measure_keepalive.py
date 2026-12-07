# SPDX-License-Identifier: GPL-3.0-or-later
"""Temporary measurement (not for main): does an nginx reload in NPM cut a reused
keep-alive connection to the admin port?

Switches one proxy host between the two CI certificates, PUT then GET, many times, with
short random pauses, in three ways:
- raw:      httpx client with keep-alive (the default)
- nokeep:   httpx client without keep-alive connections
- client:   ProxyKeep's own NpmClient (set_certificate, then proxy_host), as in a switch
Prints the error counts. Leaves the host on the main certificate.
"""

from __future__ import annotations

import collections
import json
import os
import random
import time

import httpx

from proxykeep.providers import ProviderError
from proxykeep.providers.npm import NpmClient

URL = os.environ["PROXYKEEP_LIVE_NPM_URL"].rstrip("/")
ADMIN = os.environ["PROXYKEEP_LIVE_NPM_ADMIN"]
ADMIN_PW = os.environ["PROXYKEEP_LIVE_NPM_ADMIN_PASSWORD"]
USER = os.environ["PROXYKEEP_LIVE_NPM_USER"]
USER_PW = os.environ["PROXYKEEP_LIVE_NPM_PASSWORD"]
EXPECT = json.load(open(os.environ["PROXYKEEP_LIVE_EXPECT"], encoding="utf-8"))
BUDGET = float(os.environ.get("MEASURE_SECONDS", "150"))
HOST = EXPECT["hosts"]["app.example.org"]
CERTS = (EXPECT["spare_id"], EXPECT["main_id"])


def pause(rng: random.Random) -> float:
    """Half of the rounds without a pause (a switch reads the next host at once), the rest
    0..300 ms."""
    return 0.0 if rng.random() < 0.5 else rng.uniform(0, 0.3)


def busy(seconds: float) -> None:
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        pass


def raw(keepalive: bool) -> None:
    rng = random.Random(1)  # noqa: S311 - pauses, not secrets
    limits = httpx.Limits() if keepalive else httpx.Limits(max_keepalive_connections=0)
    errors, rounds, put_ms, conns = collections.Counter(), 0, [], [0]

    def trace(name, _info):
        if name == "connection.connect_tcp.complete":
            conns[0] += 1

    with httpx.Client(base_url=URL, timeout=60, trust_env=False, limits=limits) as c:
        tok = c.post("/api/tokens", json={"identity": ADMIN, "secret": ADMIN_PW}).json()["token"]
        h = {"Authorization": f"Bearer {tok}"}
        end = time.monotonic() + BUDGET
        while time.monotonic() < end:
            cert = CERTS[rounds % 2]
            rounds += 1
            try:
                t = time.perf_counter()
                c.put(f"/api/nginx/proxy-hosts/{HOST}", headers=h, json={"certificate_id": cert},
                      extensions={"trace": trace}).raise_for_status()
                put_ms.append((time.perf_counter() - t) * 1000)
            except httpx.HTTPError as exc:
                errors[f"PUT {type(exc).__name__}"] += 1
                time.sleep(1)
                continue
            busy(pause(rng))
            try:
                c.get(f"/api/nginx/proxy-hosts/{HOST}", headers=h, extensions={"trace": trace}).raise_for_status()
            except httpx.HTTPError as exc:
                errors[f"GET {type(exc).__name__}"] += 1
        c.put(f"/api/nginx/proxy-hosts/{HOST}", headers=h, json={"certificate_id": CERTS[1]})
    put_ms.sort()
    med = put_ms[len(put_ms) // 2] if put_ms else 0
    print(f"measure: {'raw keep-alive' if keepalive else 'raw no keep-alive'}: {rounds} rounds, "
          f"{conns[0]} new connections, PUT median {med:.0f} ms, errors {dict(errors) or 0}", flush=True)


def client() -> None:
    rng = random.Random(2)  # noqa: S311 - pauses, not secrets
    errors, rounds = collections.Counter(), 0
    with NpmClient(URL, USER, USER_PW, timeout=60) as npm:
        end = time.monotonic() + BUDGET
        while time.monotonic() < end:
            cert = CERTS[rounds % 2]
            rounds += 1
            try:
                npm.set_certificate(HOST, cert)
            except ProviderError as exc:
                errors[f"PUT {exc.kind}"] += 1
                time.sleep(1)
                continue
            busy(pause(rng))
            try:
                npm.proxy_host(HOST)
            except ProviderError as exc:
                errors[f"GET {exc.kind}"] += 1
        npm.set_certificate(HOST, CERTS[1])
    print(f"measure: ProxyKeep NpmClient: {rounds} rounds, errors {dict(errors) or 0}", flush=True)


if __name__ == "__main__":
    raw(True)
    raw(False)
    client()
