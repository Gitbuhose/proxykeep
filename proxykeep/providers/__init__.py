# SPDX-License-Identifier: GPL-3.0-or-later
"""Clients for the systems ProxyKeep talks to (NPM, DNS providers).

Rules for every client:
- A response body is never logged, printed or put into an exception; errors carry a kind
  and the HTTP status only. NPM answers can contain private keys.
- Only the configured base URL is contacted; redirects are not followed and proxy
  settings from the environment are ignored (trust_env=False).
"""

from __future__ import annotations

import socket
import ssl
import threading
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
                transport: httpx.BaseTransport | None, auth=None) -> httpx.Client:
    """Every request on a connection of its own, closed after the answer on both sides
    (`Connection: close`, no pool): NPM's nginx drops idle kept-alive connections on every
    reload (see NpmClient), and the deadline watchdog in `_read_limited` needs to see the
    connection each request opens. HTTP/1.1 only: with HTTP/2, nginx counts even a fresh
    connection as idle on a reload."""
    # uncompressed answers only, so the size limit counts what reaches the memory
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity", "Connection": "close"}
    return httpx.Client(base_url=base_url, timeout=timeout, verify=verify, transport=transport, auth=auth,
                        follow_redirects=False, trust_env=False, headers=headers,
                        limits=httpx.Limits(max_connections=100, max_keepalive_connections=0))


MAX_ANSWER = 16 * 1024 * 1024    # bytes of one answer from NPM or AdGuard; a larger one is refused
# JSON values in one answer, counted before parsing as commas plus opening brackets (an upper
# bound). Parsing makes an object of each: 16 MiB of "[{},{},…]" are 5.6 million dicts and
# took 1.8 GB (measured); the most that passes now, 249,000 of them, took 15 MiB. A heavy
# proxy host (5 domains, 5 locations, advanced config) counts 65–83, so 5,000 of them fit
# and npm.MAX_ITEMS is the limit that bites.
MAX_JSON_VALUES = 500_000


def call_deadline(read_timeout: float) -> float:
    """Seconds for a whole call: twice the read timeout, at most 10 s more than it – pages
    8 s, writes 40 s. Two write calls fit between two heartbeats of the switch lock (180 s)
    and the seven calls of an upload into certactions.STALE (300 s)."""
    return min(2 * read_timeout, read_timeout + 10)


class _Watchdog:
    """httpx's timeouts count per read, so a server that sends one byte at a time could hold
    a call for hours (measured: 15 s for 15 bytes with a 4 s read timeout, and the head is
    not bounded either). The whole call gets a deadline as well (`call_deadline`):
    at the deadline the watchdog shuts the call's connection down, which wakes the blocked
    read. It learns the socket from httpcore's `connect_tcp` trace event (every request
    opens its own connection, see make_client) and keeps a duplicate of it: TLS takes the
    original socket object over (`wrap_socket` detaches it), and the duplicate can never
    point at another connection that reuses the number later. The body loop also checks
    the clock, for transports without a socket."""

    def __init__(self, seconds: float):
        self.deadline = time.monotonic() + seconds
        self.fired = False
        self._done = False
        self._sockets: list[socket.socket] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True

    def trace(self, event: str, info: dict) -> None:
        if event != "connection.connect_tcp.complete":
            return
        sock = getattr(info.get("return_value"), "get_extra_info", lambda _name: None)("socket")
        if not isinstance(sock, socket.socket):
            return
        with self._lock:
            if self._done:
                return
            try:
                dup = sock.dup()
            except OSError:
                return
            self._sockets.append(dup)
            if self.fired:
                self._shut(dup)

    def _fire(self) -> None:
        with self._lock:
            if self._done:
                return
            self.fired = True
            for sock in self._sockets:
                self._shut(sock)

    @staticmethod
    def _shut(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def expired(self) -> bool:
        return self.fired or time.monotonic() > self.deadline

    def __enter__(self) -> _Watchdog:
        self._timer.start()
        return self

    def __exit__(self, *exc) -> None:
        self._timer.cancel()
        with self._lock:
            self._done = True
            for sock in self._sockets:
                sock.close()
            self._sockets.clear()


def _read_limited(client: httpx.Client, system: str, method: str, path: str, watchdog: _Watchdog,
                  **kw) -> httpx.Response:
    """Send and read the answer, at most MAX_ANSWER bytes and within the watchdog's deadline
    (a broken or hostile server could otherwise fill the memory or hold the call)."""
    request = client.build_request(method, path, extensions={"trace": watchdog.trace}, **kw)
    resp = client.send(request, stream=True)
    try:
        if watchdog.expired():                          # the head alone took too long
            raise ProviderError(system, TIMEOUT)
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
            if watchdog.expired():
                raise ProviderError(system, TIMEOUT)
            body.append(chunk)
        # an answer without a length ends when the connection closes – the watchdog's
        # shutdown looks the same (fourth review round)
        if watchdog.expired():
            raise ProviderError(system, TIMEOUT)
    finally:
        resp.close()
    headers = [(k, v) for k, v in resp.headers.multi_items() if k.lower() not in ("content-encoding", "content-length")]
    return httpx.Response(resp.status_code, headers=headers, content=b"".join(body), request=request)


def exchange(client: httpx.Client, system: str, method: str, path: str, **kw) -> tuple[httpx.Response, int]:
    """Send a request and return (the answer, milliseconds), whatever its status: the size
    limit, the deadline and the error kinds of the way there, nothing else. For a protocol
    that says something with its error answers (ACME); everything else uses request_json."""
    start = time.monotonic()
    with _Watchdog(call_deadline(client.timeout.read or WRITE_TIMEOUT.read)) as watchdog:
        try:
            resp = _read_limited(client, system, method, path, watchdog, **kw)
        except httpx.TimeoutException:
            raise ProviderError(system, TIMEOUT) from None
        except httpx.ConnectError as exc:
            if watchdog.fired:
                raise ProviderError(system, TIMEOUT) from None
            kind = (TLS if "SSL" in type(exc.__cause__ or exc).__name__ or "CERTIFICATE" in str(exc).upper()
                    else UNREACHABLE)
            raise ProviderError(system, kind) from None
        except httpx.HTTPError:
            raise ProviderError(system, TIMEOUT if watchdog.fired else UNREACHABLE) from None
    return resp, int((time.monotonic() - start) * 1000)


def _send(client: httpx.Client, system: str, method: str, path: str, **kw) -> tuple[httpx.Response, int]:
    resp, ms = exchange(client, system, method, path, **kw)
    check_status(resp, system)
    return resp, ms


def check_status(resp: httpx.Response, system: str) -> None:
    """ProviderError with the kind that goes with the status, unless it is a 2xx."""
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


def request_json(client: httpx.Client, system: str, method: str, path: str, **kw):
    """Send a request and return (decoded JSON, milliseconds). Errors never include the body."""
    resp, ms = _send(client, system, method, path, **kw)
    return decode_json(resp, system), ms


def decode_json(resp: httpx.Response, system: str):
    """The JSON of an answer, or ProviderError PROTOCOL; never the body in the error."""
    raw = resp.content
    if raw.count(b",") + raw.count(b"{") + raw.count(b"[") > MAX_JSON_VALUES:
        raise ProviderError(system, PROTOCOL, resp.status_code)
    try:
        return resp.json()
    except (ValueError, RecursionError):           # RecursionError: deeply nested JSON (measured)
        raise ProviderError(system, PROTOCOL, resp.status_code) from None


def request_done(client: httpx.Client, system: str, method: str, path: str, **kw) -> tuple[None, int]:
    """Send a request whose answer is not wanted (NPM's upload answer holds the private
    key): only the status counts, the body is never decoded."""
    _resp, ms = _send(client, system, method, path, **kw)
    return None, ms
