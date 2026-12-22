# SPDX-License-Identifier: GPL-3.0-or-later
"""The connection limits, against a real uvicorn server on a loopback port: what happens
before the application cannot be seen through a test client."""

import asyncio
import contextlib
import errno
import logging
import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest
import uvicorn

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


@pytest.fixture(autouse=True)
def small_send_buffer(monkeypatch):
    """The kernel takes megabytes at once on loopback, as much as it likes; with 16 KiB per
    accepted connection an answer waits in the server as it does on a slow link."""
    accept = socket.socket.accept

    def small(self):
        conn, addr = accept(self)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        return conn, addr
    monkeypatch.setattr(socket.socket, "accept", small)


@pytest.fixture(scope="module")
def tls_files(tmp_path_factory) -> dict:
    d = tmp_path_factory.mktemp("tls")
    (d / "cert.pem").write_text(pem(leaf(("app.example.org",))) + chain_pem())
    (d / "key.pem").write_text(key_pem())
    return {"ssl_certfile": str(d / "cert.pem"), "ssl_keyfile": str(d / "key.pem")}


@pytest.fixture(params=["plain", "tls"])
def tls(request, tls_files) -> dict | None:
    """The files for a server with TLS, None for one without: the limits must hold on both."""
    return tls_files if request.param == "tls" else None


@contextlib.contextmanager
def serving(keep_alive: float = 5, loop: str = "proxykeep.web.connguard:new_loop", ws="none", tls: dict | None = None,
            **limits):
    """(port, server) of a uvicorn as `serve` starts it; `limits` as for protocol()."""
    config = uvicorn.Config(app, host="127.0.0.1", port=0, http=connguard.protocol(**limits), loop=loop, ws=ws,
                            log_config=None, access_log=False, lifespan="off", timeout_keep_alive=keep_alive,
                            **(tls or {}))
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


def connect(port: int, rcvbuf: int | None = None, tls: dict | None = None) -> socket.socket:
    """A connection to the server, after the handshake if it speaks TLS."""
    s = socket.socket()
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)       # before connect: fixes the window
    s.settimeout(10)
    s.connect(("127.0.0.1", port))
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        s = context.wrap_socket(s)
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
    except OSError:                        # reset, or TLS cut without a goodbye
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


def read_slowly(s: socket.socket, piece: int = 131072, pause: float = 0.04) -> tuple[bool, float]:
    """Read an answer of BIG bytes at about 3 MB a second; (whether all of it came, seconds)."""
    start, head, got, want = time.monotonic(), b"", 0, None
    with contextlib.suppress(OSError):
        while want is None or got < want:
            step = 0
            while step < piece and (want is None or got < want):      # TLS hands out 16 KiB per call
                data = s.recv(piece - step)
                if not data:
                    return False, time.monotonic() - start
                step, got = step + len(data), got + len(data)
                if want is None:
                    head += data
                    if b"\r\n\r\n" in head:
                        want = head.index(b"\r\n\r\n") + 4 + BIG
            time.sleep(pause)
    return want is not None and got == want, time.monotonic() - start


def open_connections(server, want: int, within: float = 5) -> int:
    deadline = time.monotonic() + within
    while len(server.server_state.connections) != want and time.monotonic() < deadline:
        time.sleep(0.02)
    return len(server.server_state.connections)


def test_a_connection_without_a_request_is_closed(tls):
    with serving(head_timeout=1, tls=tls) as (port, _), connect(port, tls=tls) as s:
        took = closed_after(s, 8)
    assert took is not None and 0.8 <= took < 4


def test_a_head_in_drops_does_not_prolong_it(tls):
    with serving(head_timeout=1, tls=tls) as (port, _), connect(port, tls=tls) as s:
        start = time.monotonic()
        s.sendall(b"GET / HTTP/1.1\r\nX-Slow: ")
        with contextlib.suppress(OSError):
            while time.monotonic() - start < 6:
                s.sendall(b"a")
                time.sleep(0.05)
        took = time.monotonic() - start
        assert closed_after(s, 5) is not None
    assert took < 4                                        # cut while the bytes kept coming


def test_requests_and_keep_alive_go_on_working(tls):
    """Three requests on one connection, the last one later than the limit for a head would
    allow if it counted from the connection's start; then a single byte, which takes
    uvicorn's own keep-alive timer away: the head limit closes it, as it does a
    connection that says nothing after its answer."""
    with serving(head_timeout=1.5, keep_alive=30, tls=tls) as (port, _), connect(port, tls=tls) as s:
        assert answer(s).startswith(b"HTTP/1.1 200")
        time.sleep(1)
        assert answer(s).startswith(b"HTTP/1.1 200")
        time.sleep(1)
        assert answer(s).startswith(b"HTTP/1.1 200")       # 2 s after the start: counted from the answer
        s.sendall(b"G")
        took = closed_after(s, 8)
        with connect(port, tls=tls) as quiet:
            assert answer(quiet).startswith(b"HTTP/1.1 200")
            took_quiet = closed_after(quiet, 8)
    assert took is not None and 1.2 <= took < 5
    assert took_quiet is not None and 1.2 <= took_quiet < 5


def test_two_requests_sent_at_once_are_both_answered():
    with serving(head_timeout=1) as (port, _), connect(port) as s:
        s.sendall(REQUEST % b"/slow?0.2" + REQUEST % b"/")
        data = b""
        while data.count(b"HTTP/1.1 200") < 2:
            got = s.recv(65536)
            assert got, data
            data += got


def test_a_request_under_way_is_left_alone():
    with serving(head_timeout=0.5) as (port, _), connect(port) as s:
        assert answer(s, b"/slow?2").startswith(b"HTTP/1.1 200")


def test_a_connection_another_protocol_took_over_is_left_alone():
    """ProxyKeep has no WebSocket and `serve` switches it off, but uvicorn hands a
    connection over when it is on and a library for it is installed: the limit for a
    request head must not cut what is no longer ours."""
    TakesOver.got.clear()
    with serving(head_timeout=0.5, ws=TakesOver) as (port, server), connect(port) as s:
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: app.example.org\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        assert closed_after(s, 2) is None
        assert b"".join(TakesOver.got).startswith(b"GET /ws HTTP/1.1")
        assert not server.server_state.connections


def test_more_waiting_than_allowed_closes_the_oldest(caplog, tls):
    with serving(head_timeout=30, max_waiting=5, tls=tls) as (port, server):
        with caplog.at_level(logging.WARNING, logger="proxykeep.web.connguard"), contextlib.ExitStack() as stack:
            idle = []
            for _ in range(8):
                idle.append(stack.enter_context(connect(port, tls=tls)))
                assert open_connections(server, min(len(idle), 5)) == min(len(idle), 5)
            assert [closed_after(s, 0.5) is not None for s in idle] == [True] * 3 + [False] * 5
            assert answer(idle[-1]).startswith(b"HTTP/1.1 200")      # the ones that stay are served
            assert answer(idle[3]).startswith(b"HTTP/1.1 200")
    said = [r.getMessage() for r in caplog.records]
    assert len(said) == 1 and "more than 5 connections waited to send a request" in said[0]


def test_an_answer_on_its_way_outlives_its_place_among_the_waiting(tls):
    """An answer that is complete for uvicorn but still going out: when newer connections
    take the place of its connection among the waiting, it is let go, not cut."""
    with serving(head_timeout=30, write_timeout=2, max_waiting=3, keep_alive=30, tls=tls) as (port, server):
        with connect(port, rcvbuf=65536, tls=tls) as s, contextlib.ExitStack() as stack:
            s.sendall(REQUEST % b"/lump")
            assert open_connections(server, 1) == 1
            for _ in range(5):
                stack.enter_context(connect(port, tls=tls))
            whole, _ = read_slowly(s)
            assert whole
            assert closed_after(s, 5) is not None          # and is gone once all of it has arrived


def test_an_answer_nobody_takes_is_cut(tls):
    with serving(head_timeout=30, write_timeout=1, tls=tls) as (port, server):
        with connect(port, rcvbuf=4096, tls=tls) as s:
            s.sendall(REQUEST % b"/big")
            assert open_connections(server, 1) == 1
            start = time.monotonic()
            assert open_connections(server, 0, within=15) == 0
            assert 0.8 <= time.monotonic() - start
            assert len(server.server_state.tasks) == 0         # the application's task ended with it


@pytest.mark.parametrize("path", ["/big", "/lump"])
def test_a_slow_reader_gets_all_of_it(path, tls):
    """Slower than every limit in all, but taking the answer: nothing is cut. /lump is
    complete for uvicorn at once, so the limit for the next head runs out while it goes."""
    with serving(head_timeout=0.5, write_timeout=1, tls=tls) as (port, _), connect(port, rcvbuf=65536, tls=tls) as s:
        s.sendall(REQUEST % path.encode())
        whole, took = read_slowly(s)
    assert whole and took > 2, took


class StuckTransport(asyncio.Transport):
    """A transport that has on its way what the test says: `script` is a list of
    (until this many seconds after its start, bytes), the last entry for the rest."""

    def __init__(self, script: list[tuple[float, int]]) -> None:
        super().__init__()
        self.script, self.start, self.calls = script, time.monotonic(), []

    def get_write_buffer_size(self) -> int:
        age = time.monotonic() - self.start
        return next((size for until, size in self.script if age < until), self.script[-1][1])

    def close(self) -> None:
        self.calls.append("close")

    def abort(self) -> None:
        self.calls.append("abort")

    def pause_reading(self) -> None:
        self.calls.append("pause")

    def is_closing(self) -> bool:
        return "abort" in self.calls or "close" in self.calls


class Below:
    """What asyncio's TLS transport keeps of the transport under it."""

    def __init__(self, size: int) -> None:
        self._transport = self
        self.size = size

    def get_write_buffer_size(self) -> int:
        return self.size


@pytest.mark.skipif(sys.platform != "linux", reason="the kernel's send queue is read the Linux way")
def test_what_is_on_its_way_is_counted_in_every_layer():
    """asyncio's own buffer, with TLS the buffer of the transport below, and the kernel's
    send queue: an answer the client does not read sits in the last one first."""
    from uvicorn.server import ServerState
    config = uvicorn.Config(app, http=connguard.protocol(), ws="none", log_config=None)
    config.load()
    conn = config.http_protocol_class(config=config, server_state=ServerState(), app_state={},
                                      _loop=asyncio.new_event_loop())
    try:
        conn.transport = transport = StuckTransport([(99, 300)])
        assert conn.pending() == 300
        transport._ssl_protocol = Below(4000)
        assert conn.pending() == 4300
        with socket.create_server(("127.0.0.1", 0)) as listener, connect(listener.getsockname()[1]) as client:
            served, _ = listener.accept()
            with served:
                transport.get_extra_info = lambda name, default=None: served if name == "socket" else default
                assert conn.pending() == 4300
                served.sendall(b"x" * 5000)
                assert conn.pending() >= 4300                  # sent, and confirmed or not
                transport.script, transport._ssl_protocol = [(99, 0)], Below(0)
                served.setblocking(False)
                with contextlib.suppress(BlockingIOError):
                    while True:
                        served.send(b"x" * 65536)              # until the kernel takes no more
                stuck = conn.pending()
                assert stuck > 5000
                client.settimeout(5)
                while client.recv(65536) and conn.pending():
                    pass
                assert conn.pending() == 0 < stuck             # the client took it all
    finally:
        conn.loop.close()


UNIT = 0.5          # seconds: the limit for a head in the test below; the write limit is twice that


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("script, gone_at", [
    ([(99, 0)], 1.0),                             # nothing on its way: gone at the limit for a head
    ([(99, 900)], 3.0),                           # an answer the client does not take: one write limit more
    ([(1.5, 900), (2.5, 500), (99, 100)], 4.5),   # taken twice, each within a write limit, then no more
    ([(1.5, 900), (99, 0)], 1.5),                 # all of it has arrived: gone at the next look
])
def test_what_is_on_its_way_is_waited_for_while_it_moves(script, gone_at, scheme):
    """After the limit for a head the connection takes no further request (closed without
    TLS, only not read with), and it stays for as long as a look within every write limit
    finds less on its way than before. Times in UNITs."""
    async def run():
        from uvicorn.server import ServerState
        config = uvicorn.Config(app, http=connguard.protocol(head_timeout=UNIT, write_timeout=2 * UNIT), ws="none",
                                log_config=None)
        config.load()
        conn = config.http_protocol_class(config=config, server_state=ServerState(), app_state={})
        transport = StuckTransport([(until * UNIT, size) for until, size in script])
        conn.connection_made(transport)
        conn.scheme = scheme
        assert conn in conn.waiting.members
        await asyncio.sleep((gone_at - 0.5) * UNIT)
        early = list(transport.calls)
        await asyncio.sleep(1.2 * UNIT)
        assert conn not in conn.waiting.members and conn not in conn.unread.members
        return early, transport.calls
    early, calls = asyncio.run(run())
    on_its_way = script[0][1] > 0
    assert "abort" not in early and calls[-1] == "abort"
    assert calls[:-1] == ([] if not on_its_way else ["pause"] if scheme == "https" else ["close"])


def test_room_in_the_buffer_does_not_end_the_watch_over_a_connection_let_go():
    """With TLS a connection let go is no longer read, so only the watch over what is on
    its way can end it. asyncio's word that its buffer has room again must not stop it."""
    async def run():
        from uvicorn.server import ServerState
        config = uvicorn.Config(app, http=connguard.protocol(head_timeout=UNIT, write_timeout=2 * UNIT), ws="none",
                                log_config=None)
        config.load()
        conn = config.http_protocol_class(config=config, server_state=ServerState(), app_state={})
        transport = StuckTransport([(99, 900)])
        conn.connection_made(transport)
        conn.scheme = "https"
        conn.pause_writing()
        await asyncio.sleep(1.4 * UNIT)
        assert transport.calls == ["pause"] and conn not in conn.waiting.members
        conn.resume_writing()
        await asyncio.sleep(3 * UNIT)
        assert conn not in conn.unread.members
        return transport.calls
    assert asyncio.run(run()) == ["pause", "abort"]


def test_more_answers_not_taken_than_allowed_cut_the_one_that_stood_still_longest(tls):
    """An answer counts as not taken once it has not moved for a tenth of the write limit
    (0.8 s here); two may be in that state, the others go, oldest first."""
    with serving(head_timeout=30, write_timeout=8, max_unread=2, tls=tls) as (port, server):
        with contextlib.ExitStack() as stack:
            socks = []
            for _ in range(4):
                socks.append(stack.enter_context(connect(port, rcvbuf=4096, tls=tls)))
                socks[-1].sendall(REQUEST % b"/big")
                time.sleep(0.1)
            assert open_connections(server, 4) == 4            # not yet: none has stood still for long
            assert open_connections(server, 2) == 2
            time.sleep(0.5)
            assert len(server.server_state.connections) == 2
            assert closed_after(socks[0], 2) is not None and closed_after(socks[1], 2) is not None
            whole, _ = read_slowly(socks[3], pause=0)          # the ones that stay can still take theirs
            assert whole


def test_a_reader_is_not_cut_for_answers_that_others_do_not_take(tls):
    """A slow download is under the same watch as an answer nobody takes, but it moves:
    however many others stand still, it arrives whole."""
    with serving(head_timeout=30, write_timeout=6, max_unread=2, tls=tls) as (port, server):
        with connect(port, rcvbuf=65536, tls=tls) as s, contextlib.ExitStack() as stack:
            s.sendall(REQUEST % b"/big")
            result = []
            reader = threading.Thread(target=lambda: result.append(read_slowly(s, pause=0.08)), daemon=True)
            reader.start()
            time.sleep(0.3)                                    # the download is under way and has paused the server
            for _ in range(6):
                other = stack.enter_context(connect(port, rcvbuf=4096, tls=tls))
                other.sendall(REQUEST % b"/big")
            assert open_connections(server, 7) == 7
            assert open_connections(server, 3) == 3            # four of the six were cut
            reader.join(30)
            assert result and result[0][0] and result[0][1] > 2, result


def guarded(script, scheme="https", **limits):
    """A connection of the guarded protocol on a StuckTransport; call it in a running loop."""
    from uvicorn.server import ServerState
    config = uvicorn.Config(app, http=connguard.protocol(**limits), ws="none", log_config=None)
    config.load()
    conn = config.http_protocol_class(config=config, server_state=ServerState(), app_state={})
    transport = StuckTransport(script)
    conn.connection_made(transport)
    conn.scheme = scheme
    return conn, transport


def test_a_connection_that_ends_leaves_its_rows_and_timers():
    async def run():
        conn, transport = guarded([(99, 900)], head_timeout=30, write_timeout=2)
        conn.pause_writing()
        await asyncio.sleep(0.4)                               # a tenth of the write limit, twice
        assert conn in conn.waiting.members and conn in conn.unread.members
        assert conn._head_timer is not None and conn._write_timer is not None
        conn.connection_lost(None)
        assert conn not in conn.waiting.members and conn not in conn.unread.members
        assert conn._head_timer is None and conn._write_timer is None
        conn.pause_writing()                                   # a late word from asyncio starts no new watch
        assert conn._write_timer is None
        return transport.calls
    assert asyncio.run(run()) in ([], ["close"])               # uvicorn closes what is closed already


def test_room_in_the_buffer_ends_the_watch_over_a_connection_in_use():
    """asyncio says its buffer is full, later that it has room again: the answer moves,
    the connection is not among the ones that take nothing, and nothing cuts it later."""
    async def run():
        conn, transport = guarded([(99, 900)], head_timeout=30, write_timeout=2)
        conn.pause_writing()
        await asyncio.sleep(0.4)
        assert conn in conn.unread.members
        conn.resume_writing()
        assert conn not in conn.unread.members and conn._write_timer is None
        await asyncio.sleep(2.2)
        return transport.calls
    assert asyncio.run(run()) == []


def test_an_answer_that_moves_again_no_longer_counts_as_not_taken():
    async def run():
        conn, transport = guarded([(1.0, 900), (99, 500)], head_timeout=30, write_timeout=4)
        conn.pause_writing()
        await asyncio.sleep(0.7)
        assert conn in conn.unread.members                     # stood still for a tenth of the write limit (0.4 s)
        await asyncio.sleep(0.5)
        assert conn not in conn.unread.members                 # the client took some after 1.0 s
        await asyncio.sleep(0.5)
        assert conn in conn.unread.members                     # and then no more: back from 1.4 s on
        return transport.calls
    assert asyncio.run(run()) == []


def test_keep_alive_lets_go_and_frees_the_place_among_the_waiting():
    """uvicorn's keep-alive timer with an answer on its way: let go, as after the limit
    for a head, so the connection no longer counts among the ones waiting for a request."""
    async def run():
        conn, transport = guarded([(99, 900)], head_timeout=30, write_timeout=2)
        assert conn in conn.waiting.members and conn._head_timer is not None
        conn.timeout_keep_alive_handler()
        assert conn not in conn.waiting.members and conn._head_timer is None
        return transport.calls
    assert asyncio.run(run()) == ["pause"]


def test_a_row_says_it_once_and_then_counts(caplog):
    async def run():
        made = [guarded([(99, 0)], head_timeout=30, max_waiting=1)]
        row = type(made[0][0]).waiting
        for _ in range(3):
            conn, transport = guarded([(99, 0)])
            type(conn).waiting = row                           # all four in the row of the first
            conn.waiting.discard(conn)
            row.add(conn)
            made.append((conn, transport))
        timer = row._timer
        assert timer is not None and 50 < timer.when() - asyncio.get_running_loop().time() <= connguard.REPORT_EVERY
        row._report()
        assert row._timer is not None and row._timer is not timer         # counts on
        row._report()
        assert row._timer is None                                          # nothing new: silent
        return [t.calls for _, t in made]
    with caplog.at_level(logging.WARNING, logger="proxykeep.web.connguard"):
        assert asyncio.run(run()) == [["abort"], ["abort"], ["abort"], []]
    assert [r.getMessage() for r in caplog.records] == [
        "more than 1 connections waited to send a request at a time; closed the oldest",
        "more than 1 connections waited to send a request at a time; closed the oldest 2 more times in the last minute"]


def quick_loop():
    loop = connguard.new_loop()
    loop.handshake_timeout = 1
    return loop


def test_tls_handshake_has_a_short_limit(tls_files):
    with serving(loop="test_connguard:quick_loop", tls=tls_files) as (port, _), connect(port) as s:
        took = closed_after(s, 8)                          # a TCP connection that never starts TLS
    assert took is not None and 0.8 <= took < 4
    loop = connguard.new_loop()
    assert loop.handshake_timeout == connguard.HEAD_TIMEOUT < 60
    loop.close()


def test_keep_alive_does_not_close_over_an_answer_on_its_way(tls_files, monkeypatch):
    """uvicorn closes an idle connection after its keep-alive time, also while the answer
    before is still going out, and asyncio cuts a closing TLS connection after a fixed
    time (30 s; 1 s here): the reader below would lose the rest."""
    monkeypatch.setattr(asyncio.constants, "SSL_SHUTDOWN_TIMEOUT", 1.0)
    with serving(keep_alive=0.3, head_timeout=30, write_timeout=2, tls=tls_files) as (port, _):
        with connect(port, rcvbuf=65536, tls=tls_files) as s:
            s.sendall(REQUEST % b"/lump")
            whole, took = read_slowly(s)
            assert whole and took > 2, took
            assert closed_after(s, 5) is not None          # let go: no further request


def test_the_limits_serve_uses():
    """cli.cmd_serve passes protocol() and new_loop as they are; these are their defaults."""
    p = connguard.protocol()
    assert issubclass(p, connguard.GuardedProtocol) and p.waiting is not connguard.GuardedProtocol.waiting
    assert (p.head_timeout, p.write_timeout, p.waiting.limit, p.unread.limit) == (10, 30, 128, 64)
    assert p.waiting.polite and not p.unread.polite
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


def test_no_descriptor_left_is_one_line_now_and_a_count_later(caplog):
    """asyncio reports every connection it cannot accept; the loop says it once and then
    counts. Other errors keep asyncio's report, also ones with the same error number."""
    loop = connguard.new_loop()
    full = {"message": "socket.accept() out of system resource",
            "exception": OSError(errno.EMFILE, "Too many open files")}
    try:
        with caplog.at_level(logging.ERROR):
            for _ in range(500):
                loop.call_exception_handler(dict(full))
            loop.call_exception_handler({"message": "Task exception was never retrieved",
                                         "exception": OSError(errno.ENOMEM, "Cannot allocate memory")})
            timer = loop._refused_timer
            assert timer is not None and 50 < timer.when() - loop.time() <= connguard.REPORT_EVERY
            loop._report_refused()
            assert loop._refused_timer is not None and loop._refused_timer is not timer     # counts on
            loop._report_refused()
            assert loop._refused_timer is None                                     # nothing new: silent
            loop.call_exception_handler(dict(full))
    finally:
        loop.close()
    first, other, count, again = caplog.records
    assert first.name == "proxykeep.web.connguard" and first.exc_info is None
    assert first.getMessage() == "cannot accept new connections (Too many open files); asyncio tries again every second"
    assert other.name == "asyncio" and other.getMessage().startswith("Task exception was never retrieved")
    assert other.exc_info[0] is OSError
    assert count.getMessage() == "could not accept new connections 499 more times in the last minute"
    assert again.getMessage() == first.getMessage()
