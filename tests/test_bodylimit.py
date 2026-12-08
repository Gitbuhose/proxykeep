# SPDX-License-Identifier: GPL-3.0-or-later
"""BodyLimit on its own: time limit, number of bodies read at once, bigger limit only when
the app allows it."""

from __future__ import annotations

import asyncio

from proxykeep.web.security import BodyLimit

FORM = [(b"content-type", b"application/x-www-form-urlencoded")]


def scope(path: str = "/login", headers=FORM) -> dict:
    return {"type": "http", "method": "POST", "path": path, "headers": list(headers)}


class Inner:
    """The app behind BodyLimit: records the body it got."""

    def __init__(self):
        self.bodies: list[bytes] = []

    async def __call__(self, scope, receive, send):
        message = await receive()
        self.bodies.append(message["body"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


async def call(limit: BodyLimit, sc: dict, receive) -> tuple[int, dict]:
    out = []

    async def send(message):
        out.append(message)

    await limit(sc, receive, send)
    start = next(m for m in out if m["type"] == "http.response.start")
    return start["status"], {k.decode(): v.decode() for k, v in start["headers"]}


def chunks(*parts: bytes):
    """A receive() that hands out the parts, then waits forever (a client that stopped)."""
    queue = list(parts)

    async def receive():
        if queue:
            body = queue.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(queue) or body == b"..."}
        await asyncio.Event().wait()

    return receive


def test_body_must_arrive_in_time():
    inner = Inner()
    limit = BodyLimit(inner, default=1024, timeout=0.2)
    status, headers = asyncio.run(asyncio.wait_for(call(limit, scope(), chunks(b"a=1", b"...")), 3))  # then silence
    assert status == 408 and headers["connection"] == "close"
    assert inner.bodies == []
    status, _ = asyncio.run(call(limit, scope(), chunks(b"a=1&b=2")))
    assert status == 200 and inner.bodies == [b"a=1&b=2"]


def test_only_so_many_bodies_at_once():
    async def run():
        inner = Inner()
        limit = BodyLimit(inner, default=1024, timeout=5, slots=2)
        slow = [asyncio.create_task(call(limit, scope(), chunks(b"a", b"..."))) for _ in range(2)]
        await asyncio.sleep(0.05)                       # both are reading now
        third = await asyncio.wait_for(call(limit, scope(), chunks(b"a=1")), 2)
        for t in slow:
            t.cancel()
        await asyncio.gather(*slow, return_exceptions=True)
        fourth = await call(limit, scope(), chunks(b"a=1"))     # slots free again
        return third, fourth, inner.bodies

    (status, headers), (status4, _), bodies = asyncio.run(run())
    assert status == 503 and headers["retry-after"] == "5"
    assert status4 == 200 and bodies == [b"a=1"]


def test_bigger_limit_only_when_allowed():
    inner = Inner()
    allowed = {"yes": False}
    limit = BodyLimit(inner, default=10, per_path={"/certificates/upload": 100},
                      allow_big=lambda sc: allowed["yes"])
    body = b"a=" + b"x" * 50
    assert asyncio.run(call(limit, scope("/certificates/upload"), chunks(body)))[0] == 413
    with_length = scope("/certificates/upload", FORM + [(b"content-length", str(len(body)).encode())])
    assert asyncio.run(call(limit, with_length, chunks(body)))[0] == 413
    allowed["yes"] = True
    assert asyncio.run(call(limit, scope("/certificates/upload"), chunks(body)))[0] == 200
    assert asyncio.run(call(limit, scope("/login"), chunks(body)))[0] == 413     # other paths keep the default
    assert inner.bodies == [body]
