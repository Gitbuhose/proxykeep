# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare a fresh AdGuard Home container for the live tests (CI job `npm-live`).

A fresh AdGuard Home has no configuration and serves its set-up wizard. This script
finishes the wizard through the API (`POST /control/install/configure`): web interface on
the same port as the wizard (measured: it has to listen on 0.0.0.0, a port check refuses
127.0.0.1 while the wizard holds the port), DNS inside the container, the account from
PROXYKEEP_LIVE_ADGUARD_USER / _PASSWORD. Rewrites stay empty; the tests make their own.
"""

from __future__ import annotations

import os
import sys
import time
from urllib.parse import urlsplit

import httpx

URL = os.environ["PROXYKEEP_LIVE_ADGUARD_URL"].rstrip("/")
USER = os.environ["PROXYKEEP_LIVE_ADGUARD_USER"]
PASSWORD = os.environ["PROXYKEEP_LIVE_ADGUARD_PASSWORD"]
DNS_PORT = int(os.environ.get("PROXYKEEP_LIVE_ADGUARD_DNS_PORT", "53"))


def say(text: str) -> None:
    print(f"setup-adguard: {text}", flush=True)


def main() -> None:
    with httpx.Client(base_url=URL, trust_env=False, timeout=10) as c:
        for _ in range(60):
            try:
                r = c.get("/control/install/get_addresses")
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(2)
        else:
            sys.exit("setup-adguard: the set-up wizard did not answer within 120 s")
        say(f"wizard of AdGuard Home {r.json().get('version')}")
        port = urlsplit(URL).port or 80
        r = c.post("/control/install/configure", json={
            "language": "en", "username": USER, "password": PASSWORD,
            "web": {"ip": "0.0.0.0", "port": port}, "dns": {"ip": "0.0.0.0", "port": DNS_PORT}})  # noqa: S104
        if r.status_code != 200:
            sys.exit(f"setup-adguard: configure answered {r.status_code}")
        for _ in range(30):
            try:
                r = c.get("/control/status", auth=(USER, PASSWORD))
                if r.status_code == 200 and r.json().get("running"):
                    say(f"running, version {r.json().get('version')}")
                    return
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(1)
        sys.exit("setup-adguard: AdGuard Home did not come back after the set-up")


if __name__ == "__main__":
    main()
