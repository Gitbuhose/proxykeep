# SPDX-License-Identifier: GPL-3.0-or-later
"""The connection limits, against a real uvicorn server on a loopback port: what happens
before the application cannot be seen through a test client."""

import asyncio
import contextlib
import errno
import logging
import socket
import subprocess
import sys
import threading
import time

import pytest
import uvicorn

from proxykeep import logsetup
from proxykeep.web import connguard

from certgen import chain_pem, key_pem, leaf, pem

BIG = 8 * 1024 * 1024
REQUEST = b"GET %s HTTP/1.1\r\nHost: app.example.org\r\n\r\n"


async def app(scope, receive, send):
    """/ answers "ok", /slow?<seconds> waits first, /big sends BIG bytes in pieces, /lump in one."""
    path, query = scope["path"], scope["query_string"].decode()
    if path == "/slow":
        await asyncio.sleep(float(query))
    size = BIG if path in ("/big", "/lump") else 2
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-length", str(size).encode()), (b"content-type", b"text/plain")]})
    if path == "/big":
        piece = b"x" * 65536
        for _ in range(size // len(piece)):
            await send({"type": "http.response.body", "body": piece, "more_body": True})
        await send({"type": "http.response.body", "body": b""})
    else:
        await send({"type": "http.response.body", "body": b"x" * size if path == "/lump" else b"ok"})


class TakesOver(asyncio.Protocol):
    """Stands in for a WebSocket protocol: takes the connection and keeps it."""

    got: list[bytes] = []

    def __init__(self, config, server_state, app_state) -> None:
        pass

    def data_received(self, data: bytes) -> None:
        self.got.append(data)


@contextlib.contextmanager
def serving(keep_alive: float = 5, loop: str = "auto", ws="none", **limits):
    """(port, server) of a uvicorn with the guarded protocol; `limits` as for protocol()."""
    ssl = limits.pop("ssl", {})
    config = uvicorn.Config(app, host="127.0.0.1", port=0, http=connguard.protocol(**limits), loop=loop, ws=ws,
                            log_config=None, access_log=False, lifespan="off", timeout_keep_alive=keep_alive, **ssl)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.01)
    assert server.started
    try:
        yield server.servers[0].sockets[0].getsockname()[1], server
    finally:
        server.should_exit = True
        server.force_exit = True
        thread.join(10)


def connect(port: int, rcvbuf: int | None = None) -> socket.socket:
    s = socket.socket()
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)       # before connect: fixes the window
    s.settimeout(10)
    s.connect(("127.0.0.1", port))
    return s


def closed_after(s: socket.socket, at_most: float) -> float | None:
    """Seconds until the server closed the connection, None if it is still open after `at_most`."""
    start = time.monotonic()
    s.settimeout(at_most)
    try:
        while s.recv(65536):
            pass
    except TimeoutError:
        return None
    except ConnectionError:
        pass
    return time.monotonic() - start


def answer(s: socket.socket, path: bytes = b"/") -> bytes:
    """Send a request and read its (short) answer."""
    s.sendall(REQUEST % path)
    s.settimeout(10)
    data = b""
    while b"\r\n\r\nok" not in data:
        got = s.recv(65536)
        if not got:
            break
        data += got
    return data


def open_connections(server, want: int, within: float = 5) -> int:
    deadline = time.monotonic() + within
    while len(server.server_state.connections) != want and time.monotonic() < deadline:
        time.sleep(0.02)
    return len(server.server_state.connections)


def test_a_connection_without_a_request_is_closed():
    with serving(head_timeout=0.5) as (port, _), connect(port) as s:
        took = closed_after(s, 5)
    assert took is not None and 0.4 <= took < 2


def test_a_head_in_drops_does_not_prolong_it():
    with serving(head_timeout=0.5) as (port, _), connect(port) as s:
        start, sent = time.monotonic(), 0
        s.sendall(b"GET / HTTP/1.1\r\nX-Slow: ")
        with contextlib.suppress(OSError):
            while time.monotonic() - start < 3:
                s.sendall(b"a")
                sent += 1
                time.sleep(0.05)
        took = closed_after(s, 5)
    assert took is not None and sent < 40                  # cut while the bytes kept coming


def test_requests_and_keep_alive_go_on_working():
    """Two requests on one connection, the second later than the limit for a head would
    allow if it counted from the connection's start; then a single byte, which takes
    uvicorn's own keep-alive timer away: the head limit closes it."""
    with serving(head_timeout=0.6, keep_alive=30) as (port, _), connect(port) as s:
        assert answer(s).startswith(b"HTTP/1.1 200")
        time.sleep(0.4)
        assert answer(s).startswith(b"HTTP/1.1 200")
        time.sleep(0.4)
        assert answer(s).startswith(b"HTTP/1.1 200")       # 0.8 s after the start: counted from the answer
        s.sendall(b"G")
        took = closed_after(s, 5)
        with connect(port) as quiet:                       # and so it does without that byte
            assert answer(quiet).startswith(b"HTTP/1.1 200")
            took_quiet = closed_after(quiet, 5)
    assert took is not None and 0.4 <= took < 2
    assert took_quiet is not None and 0.4 <= took_quiet < 2


def test_two_requests_sent_at_once_are_both_answered():
    with serving(head_timeout=0.5) as (port, _), connect(port) as s:
        s.sendall(REQUEST % b"/slow?0.2" + REQUEST % b"/")
        data = b""
        while data.count(b"HTTP/1.1 200") < 2:
            got = s.recv(65536)
            assert got, data
            data += got


def test_a_request_under_way_is_left_alone():
    with serving(head_timeout=0.4) as (port, _), connect(port) as s:
        assert answer(s, b"/slow?1.5").startswith(b"HTTP/1.1 200")


def test_a_connection_another_protocol_took_over_is_left_alone():
    """ProxyKeep has no WebSocket, but uvicorn hands a connection over when a library for
    it is installed: the limit for a request head must not cut what is no longer ours."""
    TakesOver.got.clear()
    with serving(head_timeout=0.4, ws=TakesOver) as (port, server), connect(port) as s:
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: app.example.org\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        assert closed_after(s, 1.2) is None
        assert b"".join(TakesOver.got).startswith(b"GET /ws HTTP/1.1")
        assert not server.server_state.connections


def test_more_waiting_than_allowed_closes_the_oldest(caplog):
    with serving(head_timeout=30, max_waiting=5) as (port, server):
        with caplog.at_level(logging.WARNING, logger="proxykeep.web.connguard"), contextlib.ExitStack() as stack:
            idle = []
            for _ in range(8):
                idle.append(stack.enter_context(connect(port)))
                assert open_connections(server, min(len(idle), 5)) == min(len(idle), 5)
            assert [closed_after(s, 0.3) is not None for s in idle] == [True] * 3 + [False] * 5
            assert answer(idle[-1]).startswith(b"HTTP/1.1 200")      # the ones that stay are served
            assert answer(idle[3]).startswith(b"HTTP/1.1 200")
    said = [r.getMessage() for r in caplog.records]
    assert len(said) == 1 and "more than 5 connections waited to send a request" in said[0]


def test_an_answer_nobody_takes_is_cut():
    with serving(head_timeout=30, write_timeout=0.6) as (port, server), connect(port, rcvbuf=4096) as s:
        s.sendall(REQUEST % b"/big")
        assert open_connections(server, 1) == 1
        start = time.monotonic()
        assert open_connections(server, 0) == 0
        assert 0.4 <= time.monotonic() - start < 3
        assert len(server.server_state.tasks) == 0             # the application's task ended with it


@pytest.mark.parametrize("path", ["/big", "/lump"])
def test_a_slow_reader_gets_all_of_it(path):
    """Slower than every limit in all, but taking the answer: nothing is cut. /lump is
    complete for uvicorn at once, so the limit for the next head runs while it goes out."""
    with serving(head_timeout=0.3, write_timeout=0.7) as (port, _), connect(port, rcvbuf=65536) as s:
        s.sendall(REQUEST % path.encode())
        got, start = 0, time.monotonic()
        while got < BIG:
            data = s.recv(131072)
            if not data:
                break
            got += len(data)
            time.sleep(0.03)
        took = time.monotonic() - start
    assert got > BIG and took > 1.5, (got, took)


class StuckTransport(asyncio.Transport):
    """A transport whose send buffer holds what the test says."""

    def __init__(self, unsent: list[int]) -> None:
        super().__init__()
        self.unsent, self.calls = unsent, []

    def get_write_buffer_size(self) -> int:
        return self.unsent.pop(0) if len(self.unsent) > 1 else self.unsent[0]

    def close(self) -> None:
        self.calls.append("close")

    def abort(self) -> None:
        self.calls.append("abort")

    def is_closing(self) -> bool:
        return bool(self.calls)


@pytest.mark.parametrize("unsent, calls", [
    ([0], ["abort"]),                                         # nothing on its way: gone at the limit
    ([900, 900], ["close", "abort"]),                         # an answer the client does not take
    ([900, 500, 100, 100], ["close", "close", "close", "abort"]),      # taken for a while, then not
])
def test_an_answer_below_the_buffer_size_is_waited_for_while_it_moves(unsent, calls):
    """The send buffer never filled, so the limit for unread answers did not start: the
    limit for the next head looks at what is left and goes on only while that shrinks."""
    async def run():
        from uvicorn.server import ServerState
        config = uvicorn.Config(app, http=connguard.protocol(head_timeout=0.05, write_timeout=0.05), ws="none",
                                log_config=None)
        config.load()
        conn = config.http_protocol_class(config=config, server_state=ServerState(), app_state={})
        transport = StuckTransport(unsent)
        conn.connection_made(transport)
        assert conn in conn.waiting.members
        await asyncio.sleep(0.05 * (len(calls) + 3))
        assert conn not in conn.waiting.members
        return transport.calls
    assert asyncio.run(run()) == calls


def test_more_unread_answers_than_allowed_cut_the_oldest():
    with serving(head_timeout=30, write_timeout=30, max_unread=2) as (port, server), contextlib.ExitStack() as stack:
        socks = []
        for n in range(4):
            socks.append(stack.enter_context(connect(port, rcvbuf=4096)))
            socks[-1].sendall(REQUEST % b"/big")
            assert open_connections(server, min(n + 1, 2)) == min(n + 1, 2)
        time.sleep(0.3)
        assert len(server.server_state.connections) == 2


def quick_loop():
    loop = connguard.new_loop()
    loop.handshake_timeout = 0.5
    return loop


def test_tls_handshake_has_a_short_limit(tmp_path):
    (tmp_path / "cert.pem").write_text(pem(leaf(("app.example.org",))) + chain_pem())
    (tmp_path / "key.pem").write_text(key_pem())
    files = {"ssl_certfile": str(tmp_path / "cert.pem"), "ssl_keyfile": str(tmp_path / "key.pem")}
    with serving(loop="test_connguard:quick_loop", ssl=files) as (port, _), connect(port) as s:
        took = closed_after(s, 5)
    assert took is not None and 0.4 <= took < 2
    loop = connguard.new_loop()
    assert loop.handshake_timeout == connguard.HEAD_TIMEOUT < 60
    loop.close()


def test_the_limits_serve_uses():
    """cli.cmd_serve passes protocol() and new_loop as they are; these are their defaults."""
    p = connguard.protocol()
    assert issubclass(p, connguard.GuardedProtocol) and p.waiting is not connguard.GuardedProtocol.waiting
    assert (p.head_timeout, p.write_timeout, p.waiting.limit, p.unread.limit) == (10, 30, 128, 64)
    assert p.head_timeout > uvicorn.Config(app).timeout_keep_alive       # idle connections end politely first


def test_file_limit_is_raised_to_the_hard_one():
    code = ("import resource\n"
            "from proxykeep.web import connguard\n"
            "hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE, (64, 512))\n"
            "print(connguard.raise_file_limit(most=256), connguard.raise_file_limit(),\n"
            "      resource.getrlimit(resource.RLIMIT_NOFILE), connguard.raise_file_limit(most=100))\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert out.stdout.strip() == "(64, 256) (256, 512) (512, 512) (512, 512)", out.stderr


def test_log_brake_lets_a_few_through_and_counts_the_rest():
    now = [0.0]
    brake = logsetup.Brake(burst=2, period=60, clock=lambda: now[0])

    def passes(text):
        record = logging.LogRecord("asyncio", logging.ERROR, __file__, 1, text, None, None)
        return record.getMessage() if brake.filter(record) else None

    flood = "socket.accept() out of system resource\nsocket: <socket fd=6>"
    assert [passes(flood) for _ in range(5)] == [flood, flood, None, None, None]
    assert passes("Task exception was never retrieved") == "Task exception was never retrieved"   # another text
    now[0] = 59
    assert passes(flood) is None
    now[0] = 60
    assert passes(flood) == flood + "\n(4 more like this were not logged)"
    assert passes(flood) == flood and passes(flood) is None


def test_log_brake_sits_on_the_event_loop_logger_once():
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    try:
        logsetup.setup()
        logsetup.setup()
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)
    assert [type(f) for f in logging.getLogger("asyncio").filters].count(logsetup.Brake) == 1


def test_no_descriptor_left_is_one_line_without_a_traceback(caplog):
    loop = connguard.new_loop()
    try:
        with caplog.at_level(logging.ERROR, logger="asyncio"):
            loop.call_exception_handler({"message": "socket.accept() out of system resource",
                                         "exception": OSError(errno.EMFILE, "Too many open files")})
            loop.call_exception_handler({"message": "something else", "exception": ValueError("boom")})
    finally:
        loop.close()
    first, second = caplog.records
    assert first.getMessage() == "cannot accept a new connection, trying again in a second: Too many open files"
    assert first.exc_info is None and first.name == "asyncio"
    assert second.getMessage().startswith("something else") and second.exc_info[0] is ValueError
