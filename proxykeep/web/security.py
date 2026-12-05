# SPDX-License-Identifier: GPL-3.0-or-later
"""Security headers for every response and the origin check for state-changing requests."""

from __future__ import annotations

from urllib.parse import urlsplit

from starlette.middleware.base import BaseHTTPMiddleware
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


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for k, v in HEADERS.items():
            response.headers.setdefault(k, v)
        if not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


class BodyLimit:
    """Before every route, also before sign-in and token checks: a request with a body must be
    a URL-encoded form and small. ProxyKeep's forms are all URL-encoded; refusing everything
    else keeps Starlette's multipart parser, which spools file parts to /tmp without a size
    limit (measured: 50 MiB to /login were accepted), from ever running. The body is read here,
    in memory, and handed on unchanged."""

    def __init__(self, app, default: int, per_path: dict[str, int] | None = None):
        self.app, self.default, self.per_path = app, default, per_path or {}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        raw = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope["headers"]]
        if sum(1 for k, _ in raw if k == "content-type") > 1:      # Starlette would read the first,
            await _plain(send, 400, "Bad Request")                  # this check the last
            return
        headers = dict(raw)
        limit = self.per_path.get(scope["path"], self.default)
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
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            if len(body) > limit:
                await _plain(send, 413, "Content Too Large")
                return
            if not message.get("more_body", False):
                break
        handed = False

        async def replay():
            nonlocal handed
            if not handed:
                handed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


async def _plain(send, status: int, text: str) -> None:
    headers = [(b"content-type", b"text/plain; charset=utf-8"), (b"cache-control", b"no-store")]
    headers += [(k.lower().encode(), v.encode()) for k, v in HEADERS.items()]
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
