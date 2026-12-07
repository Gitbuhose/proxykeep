# SPDX-License-Identifier: GPL-3.0-or-later
"""Clients for the systems ProxyKeep talks to (NPM, DNS providers).

Rules for every client:
- A response body is never logged, printed or put into an exception; errors carry a kind
  and the HTTP status only. NPM answers can contain private keys.
- Only the configured base URL is contacted; redirects are not followed and proxy
  settings from the environment are ignored (trust_env=False).
"""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass, field

import httpx

from proxykeep import __version__

USER_AGENT = f"ProxyKeep/{__version__}"
READ_TIMEOUT = httpx.Timeout(4.0, connect=2.0)     # pages: a missing system must not hang the page
WRITE_TIMEOUT = httpx.Timeout(30.0, connect=5.0)   # a switch: NPM tests and reloads nginx per host

# Error kinds, also used as translation keys (err.<kind>)
UNREACHABLE, TIMEOUT, TLS, AUTH, FORBIDDEN, NOT_FOUND, HTTP, PROTOCOL, TWO_FACTOR, REDIRECT, RATE_LIMITED = (
    "unreachable", "timeout", "tls", "auth", "forbidden", "not_found", "http", "protocol", "two_factor", "redirect",
    "rate_limited")


class ProviderError(RuntimeError):
    def __init__(self, system: str, kind: str, status: int | None = None):
        self.system, self.kind, self.status = system, kind, status
        super().__init__(f"{system}: {kind}" + (f" (HTTP {status})" if status else ""))


@dataclass(frozen=True)
class Check:
    """One line of the connection test. state: ok, warn, fail or unknown.
    `detail` is a translation key, `params` fill it in."""
    area: str
    name: str
    state: str
    detail: str
    params: dict = field(default_factory=dict)


def error_check(area: str, name: str, exc: ProviderError) -> Check:
    return Check(area, name, "fail", f"err.{exc.kind}", {"status": exc.status or ""})


def make_client(base_url: str, *, verify: bool | ssl.SSLContext, timeout: float,
                transport: httpx.BaseTransport | None, auth=None, keepalive: bool = True) -> httpx.Client:
    """`keepalive=False`: every request on a connection of its own, closed after the answer
    on both sides (see NpmClient). HTTP/1.1 only: with HTTP/2, nginx counts even a fresh
    connection as idle on a reload."""
    # uncompressed answers only, so the size limit counts what reaches the memory
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    extra = {}
    if not keepalive:
        headers["Connection"] = "close"
        extra["limits"] = httpx.Limits(max_connections=100, max_keepalive_connections=0)
    return httpx.Client(base_url=base_url, timeout=timeout, verify=verify, transport=transport, auth=auth,
                        follow_redirects=False, trust_env=False, headers=headers, **extra)


MAX_ANSWER = 16 * 1024 * 1024    # bytes of one answer from NPM or AdGuard; a larger one is refused


def _read_limited(client: httpx.Client, system: str, method: str, path: str, **kw) -> httpx.Response:
    """Send and read the answer, at most MAX_ANSWER bytes (a broken or hostile server could
    otherwise fill the memory)."""
    request = client.build_request(method, path, **kw)
    resp = client.send(request, stream=True)
    try:
        if resp.headers.get("content-encoding", "identity").strip().lower() not in ("identity", ""):
            raise ProviderError(system, PROTOCOL, resp.status_code)     # asked for identity: a packed answer
        length = (resp.headers.get("content-length") or "0").strip()  # would be unpacked before counting
        if not length.isdigit() or int(length) > MAX_ANSWER:
            raise ProviderError(system, PROTOCOL, resp.status_code)
        body, size = [], 0
        for chunk in resp.iter_bytes():
            size += len(chunk)
            if size > MAX_ANSWER:
                raise ProviderError(system, PROTOCOL, resp.status_code)
            body.append(chunk)
    finally:
        resp.close()
    headers = [(k, v) for k, v in resp.headers.multi_items() if k.lower() not in ("content-encoding", "content-length")]
    return httpx.Response(resp.status_code, headers=headers, content=b"".join(body), request=request)


def _send(client: httpx.Client, system: str, method: str, path: str, **kw) -> tuple[httpx.Response, int]:
    start = time.monotonic()
    try:
        resp = _read_limited(client, system, method, path, **kw)
    except httpx.TimeoutException:
        raise ProviderError(system, TIMEOUT) from None
    except httpx.ConnectError as exc:
        kind = TLS if "SSL" in type(exc.__cause__ or exc).__name__ or "CERTIFICATE" in str(exc).upper() else UNREACHABLE
        raise ProviderError(system, kind) from None
    except httpx.HTTPError:
        raise ProviderError(system, UNREACHABLE) from None
    ms = int((time.monotonic() - start) * 1000)
    if resp.is_redirect:
        raise ProviderError(system, REDIRECT, resp.status_code)
    if resp.status_code == 401:
        raise ProviderError(system, AUTH, 401)
    if resp.status_code == 403:
        raise ProviderError(system, FORBIDDEN, 403)
    if resp.status_code == 404:
        raise ProviderError(system, NOT_FOUND, 404)
    if resp.status_code == 429:
        raise ProviderError(system, RATE_LIMITED, 429)
    if resp.status_code >= 300:
        raise ProviderError(system, HTTP, resp.status_code)
    return resp, ms


def request_json(client: httpx.Client, system: str, method: str, path: str, **kw):
    """Send a request and return (decoded JSON, milliseconds). Errors never include the body."""
    resp, ms = _send(client, system, method, path, **kw)
    try:
        return resp.json(), ms
    except (ValueError, RecursionError):           # RecursionError: deeply nested JSON (measured)
        raise ProviderError(system, PROTOCOL, resp.status_code) from None


def request_done(client: httpx.Client, system: str, method: str, path: str, **kw) -> tuple[None, int]:
    """Send a request whose answer is not wanted (NPM's upload answer holds the private
    key): only the status counts, the body is never decoded."""
    _resp, ms = _send(client, system, method, path, **kw)
    return None, ms
