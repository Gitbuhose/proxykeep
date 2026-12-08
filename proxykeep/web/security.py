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
    must arrive within `timeout` seconds (else 408), at most `slots` bodies are read at a
    time (else 503), and a bigger limit from `per_path` applies only if `allow_big(scope)`
    says so – the app lets only requests with a validly signed session cookie send more
    than `default` bytes."""

    def __init__(self, app, default: int, per_path: dict[str, int] | None = None, *, timeout: float = 15.0,
                 slots: int = 64, allow_big: Callable[[dict], bool] | None = None):
        self.app, self.default, self.per_path = app, default, per_path or {}
        self.timeout, self.allow_big = timeout, allow_big or (lambda scope: True)
        self.slots = asyncio.Semaphore(slots)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        raw = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope["headers"]]
        if sum(1 for k, _ in raw if k == "content-type") > 1:      # Starlette would read the first,
            await _plain(send, 400, "Bad Request")                  # this check the last
            return
        headers = dict(raw)
        limit = self.default
        if scope["path"] in self.per_path and self.allow_big(scope):
            limit = self.per_path[scope["path"]]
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
        if self.slots.locked():                                     # all slots busy: no queue
            await _plain(send, 503, "Service Unavailable", retry_after=True)
            return
        async with self.slots:
            try:
                async with asyncio.timeout(self.timeout):
                    body = await _read(receive, limit)
            except TimeoutError:
                await _plain(send, 408, "Request Timeout")
                return
        if body is None:                                            # client went away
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


async def _read(receive, limit: int) -> bytearray | None:
    """The whole body, or as soon as it is longer than `limit`, the part read so far; None
    if the client disconnected."""
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return None
        body += message.get("body", b"")
        if len(body) > limit or not message.get("more_body", False):
            return body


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
