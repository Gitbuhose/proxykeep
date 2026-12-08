# SPDX-License-Identifier: GPL-3.0-or-later
"""Security headers for every response, limits for request bodies and the origin check
for state-changing requests."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders
from starlette.requests import Request

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")

HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}


class SecurityHeaders:
    """Pure ASGI wrapper that adds HEADERS (and `Cache-Control: no-store` outside /static/)
    to every response passing through it. The app installs it around Starlette's whole
    middleware stack (see `web.app`), so it also covers the 500 of ServerErrorMiddleware,
    the 400 of TrustedHostMiddleware and the answers of BodyLimit. Headers a response
    sets itself win."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        static = scope["path"].startswith("/static/")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])            # optional in ASGI
                headers = MutableHeaders(scope=message)
                for k, v in HEADERS.items():
                    headers.setdefault(k, v)
                if not static:
                    headers.setdefault("Cache-Control", "no-store")
            await send(message)

        await self.app(scope, receive, send_with_headers)


class BodyLimit:
    """Before every route, also before sign-in and token checks: a request with a body must be
    a URL-encoded form and small. ProxyKeep's forms are all URL-encoded; refusing everything
    else keeps Starlette's multipart parser, which spools file parts to /tmp without a size
    limit (measured: 50 MiB to /login were accepted), from ever running. The body is read here,
    in memory, and handed on unchanged.

    Reading is bounded in time and in number: uvicorn waits for a body as long as the client
    likes (measured: a silent body held for 45 s, 500 slow bodies for over 60 s), and every
    waiting body sits in memory (measured: 300 bodies of 1 MiB to the upload path took the
    process from 111 to 464 MiB, and it did not shrink after they closed). So the whole body
    must arrive within `timeout` seconds (else 408), and a bigger limit from `per_path`
    applies only if `signed(scope)` says so – the app passes a check for a validly signed
    session cookie.

    Without a signed session, a body still incomplete after `grace` seconds needs one of
    `slots` places to go on (else 503, no queue). A form from a browser arrives with its
    headers, so sign-in never competes for a place; only bodies that are really slow do.
    (A plain cap on all bodies let 64 idle connections block every POST, sign-in included
    – found in the second review.) Signed requests need no place: only the administrator's
    browser has such a cookie. Bodies inside the grace are capped too (`in_grace`, 503 when
    full): 1000 connections with 60 KB each took 125 MiB for that second (measured in the
    third review); 512 × 64 KiB is at most 32 MiB. What has arrived with the headers is read
    first and needs neither: a complete form is never refused (fourth review). Without
    `signed`, no request counts as signed."""

    def __init__(self, app, default: int, per_path: dict[str, int] | None = None, *, timeout: float = 15.0,
                 grace: float = 1.0, slots: int = 64, in_grace: int = 512,
                 signed: Callable[[dict], bool] | None = None):
        self.app, self.default, self.per_path = app, default, per_path or {}
        self.timeout, self.grace, self.signed = timeout, grace, signed or (lambda scope: False)
        self.slots = asyncio.Semaphore(slots)
        self.in_grace, self.reading = in_grace, 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        raw = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope["headers"]]
        if sum(1 for k, _ in raw if k == "content-type") > 1:      # Starlette would read the first,
            await _plain(send, 400, "Bad Request")                  # this check the last
            return
        headers = dict(raw)
        signed = self.signed(scope)
        limit = self.per_path[scope["path"]] if signed and scope["path"] in self.per_path else self.default
        length = headers.get("content-length", "").strip()
        if length and not length.isdigit():
            await _plain(send, 400, "Bad Request")
            return
        has_body = (length not in ("", "0")) or "transfer-encoding" in headers
        kind = headers.get("content-type", "").split(";")[0].strip().lower()
        if has_body and kind != "application/x-www-form-urlencoded":
            await _plain(send, 415, "Unsupported Media Type")
            return
        if length and int(length) > limit:
            await _plain(send, 413, "Content Too Large")
            return
        body = bytearray()
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(self.timeout):
                state = SLOW
                if not signed:
                    # what has already arrived with the headers counts against no limit: a
                    # form from a browser is complete here (fourth review round)
                    state = await _read(receive, body, limit, loop.time())
                    if state == SLOW:
                        if self.reading >= self.in_grace:
                            await _plain(send, 503, "Service Unavailable", retry_after=True)
                            return
                        self.reading += 1
                        try:
                            state = await _read(receive, body, limit, loop.time() + self.grace)
                        finally:
                            self.reading -= 1
                else:
                    state = await _read(receive, body, limit, None)
                if state == SLOW:
                    if self.slots.locked():                         # all places taken: no queue
                        await _plain(send, 503, "Service Unavailable", retry_after=True)
                        return
                    async with self.slots:
                        state = await _read(receive, body, limit, None)
        except TimeoutError:
            await _plain(send, 408, "Request Timeout")
            return
        if state == GONE:                                           # client went away
            return
        if len(body) > limit:
            await _plain(send, 413, "Content Too Large")
            return
        handed = False

        async def replay():
            nonlocal handed
            if not handed:
                handed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


DONE, SLOW, GONE = "done", "slow", "gone"


async def _read(receive, body: bytearray, limit: int, until: float | None) -> str:
    """Add to `body` until it is complete or longer than `limit` (DONE), the client went away
    (GONE) or the loop time `until` passed (SLOW; the message being awaited stays with the
    server and comes with the next receive)."""
    while True:
        try:
            if until is None:
                message = await receive()
            else:
                async with asyncio.timeout_at(until):
                    message = await receive()
        except TimeoutError:
            if until is None:
                raise
            return SLOW
        if message["type"] == "http.disconnect":
            return GONE
        body += message.get("body", b"")
        if len(body) > limit or not message.get("more_body", False):
            return DONE


async def _plain(send, status: int, text: str, retry_after: bool = False) -> None:
    """A short text answer; the security headers come from SecurityHeaders around the app.
    `Connection: close`, because the rest of the body was not read."""
    headers = [(b"content-type", b"text/plain; charset=utf-8"), (b"connection", b"close")]
    if retry_after:
        headers.append((b"retry-after", b"5"))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": text.encode()})


def _netloc(scheme: str, netloc: str) -> str:
    netloc = netloc.lower()
    for default in ((":80", "http"), (":443", "https")):
        if scheme == default[1] and netloc.endswith(default[0]):
            return netloc[: -len(default[0])]
    return netloc


def same_origin(request: Request) -> bool:
    """True if the Origin (or, without one, the Referer) names the host the request was
    sent to. Only host and port are compared, so it also works behind a TLS proxy that
    keeps the Host header. Requests with neither header are refused."""
    host = request.headers.get("host", "").lower()
    if not host:
        return False
    source = request.headers.get("origin")
    if not source or source == "null":
        source = request.headers.get("referer")
    if not source:
        return False
    parts = urlsplit(source)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return False
    their = _netloc(parts.scheme, parts.netloc)
    ours_http, ours_https = _netloc("http", host), _netloc("https", host)
    return their in (ours_http, ours_https)
