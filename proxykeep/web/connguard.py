# SPDX-License-Identifier: GPL-3.0-or-later
"""Limits for connections that uvicorn would keep for as long as the client likes.

uvicorn closes a connection only after an answer (keep-alive, 5 s), and it drops that
timer with the first byte that arrives. A connection that never sends a request, sends
its request head a byte at a time or does not take its answer stays open without an end
(measured with uvicorn 0.55 and 0.58); enough of them use up the file descriptors of the
process, and then no page answers any more.

The rules here apply before the application sees anything:

- A connection without a request under way has HEAD_TIMEOUT seconds to deliver a complete
  request head, counted from its start or from the end of the answer before. Bytes that
  arrive do not prolong it. If the answer before has not gone out by then, the connection
  takes no further request and stays for as long as the client takes some of the answer
  in every WRITE_TIMEOUT seconds.
- At most MAX_WAITING connections wait for a request head at a time; one more closes the
  one that has waited longest. A browser sends its request with the connection, so it is
  the idle ones that go.
- An answer the client does not take: while the send buffer is full (64 KiB), the client
  must take some of it in every WRITE_TIMEOUT seconds, or the connection is cut. At most
  MAX_UNREAD connections have a full send buffer at a time; one more cuts the oldest.
- With TLS, the handshake has HEAD_TIMEOUT seconds instead of asyncio's 60.

The request body is the application's matter (web/security.py). Not covered: nothing
here counts by client address (behind a reverse proxy all clients share one), so a flood
of new connections still costs service while it lasts; and unfinished TLS handshakes are
limited in time only, not in number.

The class builds on uvicorn's h11 protocol and on four of its members: `cycle` with
`response_complete`, `transport`, `on_response_complete` and `handle_websocket_upgrade`.
tests/test_connguard.py runs it against a real server, so a uvicorn that changed them
fails there and not in production.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import time

from uvicorn.protocols.http.h11_impl import H11Protocol

log = logging.getLogger(__name__)

HEAD_TIMEOUT = 10.0      # seconds; above uvicorn's keep-alive of 5 s, which closes idle connections politely
WRITE_TIMEOUT = 30.0     # seconds in which a client must take some of an answer that waits for it
MAX_WAITING = 128
MAX_UNREAD = 64
FILE_LIMIT = 65536       # the soft limit of open files is raised to the hard one, at most to this
REPORT_EVERY = 60.0      # seconds between two log lines about dropped connections


class Row:
    """Connections in the order they came, at most `limit`; one more cuts the oldest."""

    def __init__(self, limit: int, what: str) -> None:
        self.limit = limit
        self.what = what
        self.members: dict[GuardedProtocol, None] = {}
        self.dropped = 0
        self.reported = -REPORT_EVERY

    def add(self, conn: GuardedProtocol) -> None:
        self.members[conn] = None
        while len(self.members) > self.limit:
            oldest = next(iter(self.members))
            del self.members[oldest]
            oldest.cut()
            self.dropped += 1
        now = time.monotonic()
        if self.dropped and now - self.reported >= REPORT_EVERY:
            log.warning("more than %d connections %s at a time; closed the oldest (%d since the last report)",
                        self.limit, self.what, self.dropped)
            self.dropped, self.reported = 0, now

    def discard(self, conn: GuardedProtocol) -> None:
        self.members.pop(conn, None)


class GuardedProtocol(H11Protocol):
    """uvicorn's HTTP/1.1 protocol with the limits above. Use `protocol()` to get a class
    with rows of its own."""

    head_timeout = HEAD_TIMEOUT
    write_timeout = WRITE_TIMEOUT
    waiting = Row(MAX_WAITING, "waited to send a request")
    unread = Row(MAX_UNREAD, "did not take their answer")

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._head_timer: asyncio.TimerHandle | None = None
        self._write_timer: asyncio.TimerHandle | None = None
        self._unsent: int | None = None       # bytes of the last answer not sent when last looked
        self._stuck = 0                       # the same while the send buffer is full
        self._gone = False

    def cut(self) -> None:
        """Close at once, without waiting for what the client has not taken."""
        if not self._gone:
            self._leave()
            self.transport.abort()

    def _leave(self) -> None:
        self._gone = True
        for timer in (self._head_timer, self._write_timer):
            if timer is not None:
                timer.cancel()
        self._head_timer = self._write_timer = None
        self.waiting.discard(self)
        self.unread.discard(self)

    # --- waiting for a request head

    def _watch_head(self) -> None:
        if self._gone:
            return
        if self.cycle is None or self.cycle.response_complete:          # no request under way
            if self._head_timer is None:
                self._head_timer = self.loop.call_later(self.head_timeout, self._head_late)
                self.waiting.add(self)
        elif self._head_timer is not None:
            self._head_timer.cancel()
            self._head_timer = None
            self.waiting.discard(self)

    def _head_late(self) -> None:
        self._head_timer = None
        unsent = self.transport.get_write_buffer_size()
        if unsent and (self._unsent is None or unsent < self._unsent):
            # the answer before is still going out and the client takes it: no further
            # request, and another period as long as it goes on taking
            self._unsent = unsent
            self.transport.close()
            self._head_timer = self.loop.call_later(self.write_timeout, self._head_late)
        else:
            self.cut()

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        self._watch_head()

    def data_received(self, data: bytes) -> None:
        super().data_received(data)
        self._watch_head()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        self._watch_head()

    def handle_websocket_upgrade(self, event) -> None:
        self._leave()                         # another protocol takes the connection over
        super().handle_websocket_upgrade(event)

    def connection_lost(self, exc: Exception | None) -> None:
        self._leave()
        super().connection_lost(exc)

    # --- an answer nobody takes

    def pause_writing(self) -> None:
        super().pause_writing()
        if self._write_timer is None and not self._gone:
            self._stuck = self.transport.get_write_buffer_size()
            self._write_timer = self.loop.call_later(self.write_timeout, self._write_late)
            self.unread.add(self)

    def _write_late(self) -> None:
        self._write_timer = None
        unsent = self.transport.get_write_buffer_size()
        if unsent < self._stuck:              # the client takes it, if slowly: another period
            self._stuck = unsent
            self._write_timer = self.loop.call_later(self.write_timeout, self._write_late)
        else:
            self.cut()

    def resume_writing(self) -> None:
        super().resume_writing()
        if self._write_timer is not None:
            self._write_timer.cancel()
            self._write_timer = None
            self.unread.discard(self)


def protocol(*, head_timeout: float = HEAD_TIMEOUT, write_timeout: float = WRITE_TIMEOUT,
             max_waiting: int = MAX_WAITING, max_unread: int = MAX_UNREAD) -> type[GuardedProtocol]:
    """The protocol class for one server (`uvicorn.run(http=...)`)."""
    return type("GuardedProtocol", (GuardedProtocol,), {
        "head_timeout": head_timeout, "write_timeout": write_timeout,
        "waiting": Row(max_waiting, "waited to send a request"),
        "unread": Row(max_unread, "did not take their answer")})


def _loop_error(loop: asyncio.AbstractEventLoop, context: dict) -> None:
    """No file descriptor left for a new connection: one line instead of asyncio's
    traceback, which says nothing more and which Python 3.15 cannot even write in that
    state (measured: the log then holds "--- Logging error ---" alone). The logger
    `asyncio` carries the brake of logsetup.py. Everything else goes asyncio's way."""
    exc = context.get("exception")
    if isinstance(exc, OSError) and exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
        logging.getLogger("asyncio").error(
            "cannot accept a new connection, trying again in a second: %s", exc.strerror or exc)
    else:
        loop.default_exception_handler(context)


class Loop(asyncio.SelectorEventLoop):
    """asyncio's loop, with HEAD_TIMEOUT for a TLS handshake where the caller names none
    (uvicorn does not; asyncio's own limit is 60 s), and with a short report when the
    process has run out of file descriptors."""

    handshake_timeout = HEAD_TIMEOUT

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.set_exception_handler(_loop_error)

    async def create_server(self, *args, ssl=None, ssl_handshake_timeout=None, **kwargs):
        if ssl is not None and ssl_handshake_timeout is None:
            ssl_handshake_timeout = self.handshake_timeout
        return await super().create_server(*args, ssl=ssl, ssl_handshake_timeout=ssl_handshake_timeout, **kwargs)


def new_loop() -> asyncio.AbstractEventLoop:
    """For `uvicorn.run(loop="proxykeep.web.connguard:new_loop")`."""
    return Loop()


def raise_file_limit(most: int = FILE_LIMIT) -> tuple[int, int]:
    """Raise the soft limit of open files to the hard one (at most `most`); returns
    (before, now). Docker often starts a container with 1024 and a far higher hard limit."""
    import resource  # POSIX only; imported here so the module loads elsewhere too

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = most if hard == resource.RLIM_INFINITY else min(hard, most)
    if soft != resource.RLIM_INFINITY and soft < want:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
        except (ValueError, OSError):
            return soft, soft
        return soft, want
    return soft, soft
