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


def delayed(first: bytes, rest: bytes, after: float):
    """A receive() for a slow but honest client: `first`, a pause, then `rest`."""
    queue = [first, rest]

    async def receive():
        if len(queue) == 1:
            await asyncio.sleep(after)
        body = queue.pop(0)
        return {"type": "http.request", "body": body, "more_body": bool(queue)}

    return receive


def test_body_must_arrive_in_time():
    inner = Inner()
    limit = BodyLimit(inner, default=1024, timeout=0.2)
    status, headers = asyncio.run(asyncio.wait_for(call(limit, scope(), chunks(b"a=1", b"...")), 3))  # then silence
    assert status == 408 and headers["connection"] == "close"
    assert inner.bodies == []
    status, _ = asyncio.run(call(limit, scope(), chunks(b"a=1&b=2")))
    assert status == 200 and inner.bodies == [b"a=1&b=2"]


def test_only_so_many_slow_bodies_at_once():
    """Bodies still incomplete after the grace need a place; complete ones never do, so idle
    connections cannot block sign-in (second review, A1). Signed requests need no place."""
    async def run():
        inner = Inner()
        signed = {"yes": False}
        limit = BodyLimit(inner, default=1024, timeout=5, grace=0.05, slots=2, signed=lambda sc: signed["yes"])
        slow = [asyncio.create_task(call(limit, scope(), chunks(b"a", b"..."))) for _ in range(2)]
        await asyncio.sleep(0.2)                                 # both past the grace, both hold a place
        complete = await asyncio.wait_for(call(limit, scope(), chunks(b"a=1")), 2)
        third_slow = await asyncio.wait_for(call(limit, scope(), chunks(b"b", b"...")), 2)
        signed["yes"] = True
        signed_result = await asyncio.wait_for(call(limit, scope(), delayed(b"c=", b"3", 0.2)), 2)
        for t in slow:
            t.cancel()
        await asyncio.gather(*slow, return_exceptions=True)
        signed["yes"] = False
        later_slow = await asyncio.wait_for(call(limit, scope(), delayed(b"d=", b"4", 0.2)), 2)  # places free
        return complete, third_slow, signed_result, later_slow, inner.bodies

    complete, (status, headers), signed_result, later, bodies = asyncio.run(run())
    assert complete[0] == 200
    assert status == 503 and headers["retry-after"] == "5"
    assert signed_result[0] == 200 and later[0] == 200
    assert bodies == [b"a=1", b"c=3", b"d=4"]


def test_slow_body_with_a_place_still_has_the_time_limit():
    inner = Inner()
    limit = BodyLimit(inner, default=1024, timeout=0.3, grace=0.05, signed=lambda sc: False)
    status, _ = asyncio.run(asyncio.wait_for(call(limit, scope(), chunks(b"a", b"...")), 3))
    assert status == 408 and inner.bodies == []


def test_bigger_limit_only_when_allowed():
    inner = Inner()
    allowed = {"yes": False}
    limit = BodyLimit(inner, default=10, per_path={"/certificates/upload": 100},
                      signed=lambda sc: allowed["yes"])
    body = b"a=" + b"x" * 50
    assert asyncio.run(call(limit, scope("/certificates/upload"), chunks(body)))[0] == 413
    with_length = scope("/certificates/upload", FORM + [(b"content-length", str(len(body)).encode())])
    assert asyncio.run(call(limit, with_length, chunks(body)))[0] == 413
    allowed["yes"] = True
    assert asyncio.run(call(limit, scope("/certificates/upload"), chunks(body)))[0] == 200
    assert asyncio.run(call(limit, scope("/login"), chunks(body)))[0] == 413     # other paths keep the default
    assert inner.bodies == [body]


def test_headers_also_when_the_app_sends_none():
    """ASGI makes `headers` optional in http.response.start."""
    from proxykeep.web.security import SecurityHeaders

    async def bare(scope, receive, send):
        await send({"type": "http.response.start", "status": 204})
        await send({"type": "http.response.body", "body": b""})

    out = []

    async def send(message):
        out.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(SecurityHeaders(bare)({"type": "http", "method": "GET", "path": "/x", "headers": []}, receive, send))
    names = {k.decode() for k, _ in out[0]["headers"]}
    assert {"content-security-policy", "x-frame-options", "cache-control"} <= names


def test_bodies_in_the_grace_are_capped_too():
    """Third review round: inside the grace, bodies needed no place and their number had no
    limit (1000 connections × 60 KB took 125 MiB for that second, measured). Fourth round:
    the cap must not refuse a form that is already complete, or 512 started bodies a
    second would block sign-in again."""
    async def run():
        inner = Inner()
        signed = {"yes": False}
        limit = BodyLimit(inner, default=1024, timeout=5, grace=1, in_grace=1, signed=lambda sc: signed["yes"])
        waiting = asyncio.create_task(call(limit, scope(), chunks(b"a", b"...")))
        await asyncio.sleep(0.05)                                # inside its grace
        complete = await asyncio.wait_for(call(limit, scope(), chunks(b"b=2")), 2)
        started = await asyncio.wait_for(call(limit, scope(), chunks(b"x", b"...")), 2)
        signed["yes"] = True
        third = await asyncio.wait_for(call(limit, scope(), delayed(b"c=", b"3", 0.05)), 2)
        signed["yes"] = False
        waiting.cancel()
        await asyncio.gather(waiting, return_exceptions=True)
        fourth = await asyncio.wait_for(call(limit, scope(), delayed(b"d=", b"4", 0.05)), 2)   # counter back to 0
        return complete, started, third, fourth, inner.bodies

    complete, (status, headers), third, fourth, bodies = asyncio.run(run())
    assert complete[0] == 200
    assert status == 503 and headers["retry-after"] == "5"
    assert third[0] == 200 and fourth[0] == 200 and bodies == [b"b=2", b"c=3", b"d=4"]


def test_without_signed_nothing_counts_as_signed():
    inner = Inner()
    limit = BodyLimit(inner, default=10, per_path={"/certificates/upload": 100})
    assert asyncio.run(call(limit, scope("/certificates/upload"), chunks(b"a=" + b"x" * 50)))[0] == 413
