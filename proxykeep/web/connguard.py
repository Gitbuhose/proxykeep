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
  arrive do not prolong it. After that it is let go: cut if nothing is on its way to the
  client; otherwise it takes no further request, and the answer goes out under the rule
  after the next.
- At most MAX_WAITING connections wait for a request head at a time; one more lets the
  one go that has waited longest. A browser sends its request with the connection, so it
  is the idle ones that go.
- An answer the client does not take: while the send buffer is full, or after the
  connection was let go, the client must take some of what is on its way in every
  WRITE_TIMEOUT seconds, or the connection is cut. An answer that has not moved for a
  tenth of that time counts as not taken: at most MAX_UNREAD connections are in that
  state at a time, and one more cuts the one that got there first. A client that takes
  some of its answer at least every 3 s is not cut for what others do. The watch starts
  when asyncio's buffer is full or the connection is let go; an answer that fits into
  the buffer (with TLS about half a megabyte) waits for that among the MAX_WAITING.
- With TLS, the handshake has HEAD_TIMEOUT seconds instead of asyncio's 60.

"On its way" is counted over all layers (`pending()`): asyncio's buffers, with TLS also
the ones of the transport below, and the kernel's send queue. asyncio's own figure alone
is not enough: with TLS it says 0 while most of an answer still waits below (measured),
and without TLS it only moves when the kernel's buffer has room again, which can be
megabytes apart.

The request body is the application's matter (web/security.py). Not covered: nothing
here counts by client address (behind a reverse proxy all clients share one), so a flood
of new connections still costs service while it lasts; and unfinished TLS handshakes are
limited in time only, not in number.

The class builds on uvicorn's h11 protocol and on these of its members: `cycle` with
`response_complete`, `transport`, `loop`, `scheme`, `on_response_complete`,
`timeout_keep_alive_handler` and `handle_websocket_upgrade`; `pending()` also reads two
private members of asyncio's TLS transport. tests/test_connguard.py runs all of it
against a real server, with and without TLS, so a uvicorn or a Python that changed them
fails there and not in production.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import struct

from uvicorn.protocols.http.h11_impl import H11Protocol

try:  # the kernel's send queue: Linux; elsewhere pending() goes by asyncio's buffers alone
    import fcntl
    import termios
except ImportError:  # pragma: no cover
    fcntl = termios = None  # type: ignore[assignment]

log = logging.getLogger(__name__)

HEAD_TIMEOUT = 10.0      # seconds; above uvicorn's keep-alive of 5 s, which closes idle connections politely
WRITE_TIMEOUT = 30.0     # seconds in which a client must take some of an answer that waits for it
MAX_WAITING = 128
MAX_UNREAD = 64
LOOKS = 60               # looks at an answer on its way per WRITE_TIMEOUT
STILL = 0.1              # of WRITE_TIMEOUT without progress, and an answer counts as not taken
FILE_LIMIT = 65536       # the soft limit of open files is raised to the hard one, at most to this
REPORT_EVERY = 60.0      # seconds between two log lines about dropped or refused connections


class Row:
    """Connections in the order they came, at most `limit`; one more drops the oldest:
    lets it go (`polite`) or cuts it. The log gets one line for the first one dropped and
    then one a minute with the count."""

    def __init__(self, limit: int, what: str, *, polite: bool) -> None:
        self.limit = limit
        self.what = what
        self.polite = polite
        self.members: dict[GuardedProtocol, None] = {}
        self.dropped = 0
        self._timer: asyncio.TimerHandle | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def add(self, conn: GuardedProtocol) -> None:
        self.members[conn] = None
        while len(self.members) > self.limit:
            oldest = next(iter(self.members))
            del self.members[oldest]
            if self.polite:
                oldest.let_go()
            else:
                oldest.cut()
            if self._timer is None:
                log.warning("more than %d connections %s at a time; closed the oldest", self.limit, self.what)
                self._loop = conn.loop
                self._timer = self._loop.call_later(REPORT_EVERY, self._report)
            else:
                self.dropped += 1

    def _report(self) -> None:
        self._timer = None
        if self.dropped:
            log.warning("more than %d connections %s at a time; closed the oldest %d more times in the last minute",
                        self.limit, self.what, self.dropped)
            self.dropped = 0
            self._timer = self._loop.call_later(REPORT_EVERY, self._report)

    def discard(self, conn: GuardedProtocol) -> None:
        self.members.pop(conn, None)


def _rows(max_waiting: int, max_unread: int) -> dict:
    return {"waiting": Row(max_waiting, "waited to send a request", polite=True),
            "unread": Row(max_unread, "took nothing of their answer", polite=False)}


class GuardedProtocol(H11Protocol):
    """uvicorn's HTTP/1.1 protocol with the limits above. Use `protocol()` to get a class
    with rows of its own."""

    head_timeout = HEAD_TIMEOUT
    write_timeout = WRITE_TIMEOUT
    waiting, unread = _rows(MAX_WAITING, MAX_UNREAD).values()

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._head_timer: asyncio.TimerHandle | None = None
        self._write_timer: asyncio.TimerHandle | None = None
        self._stuck = 0             # the least that was on its way at a look ...
        self._stuck_since = 0.0     # ... and when it got there
        self._let_go = False        # closing: no further request, only what is on its way
        self._gone = False

    def pending(self) -> int:
        """Bytes on their way to the client that it has not confirmed: in asyncio's
        buffers (with TLS also the transport's below) and in the kernel's send queue."""
        count = self.transport.get_write_buffer_size()
        below = getattr(getattr(self.transport, "_ssl_protocol", None), "_transport", None)
        if below is not None:
            count += below.get_write_buffer_size()
        sock = self.transport.get_extra_info("socket")
        if sock is not None and fcntl is not None:
            try:
                count += struct.unpack("i", fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, bytes(4)))[0]
            except (OSError, ValueError):
                pass
        return count

    def cut(self) -> None:
        """Close at once, without waiting for what the client has not taken."""
        if not self._gone:
            self._leave()
            self.transport.abort()

    def let_go(self) -> None:
        """No further request on this connection. What is on its way may still go out,
        for as long as the client takes some of it. Without TLS the connection is closed
        for that: asyncio sends the rest and the client sees the end with the last byte.
        With TLS it only stops reading, and is cut once all has arrived: asyncio gives a
        closing TLS connection a fixed time and then cuts it, however well the client
        reads."""
        if self._gone or self._let_go:
            return
        if not self.pending():
            self.cut()
            return
        self._let_go = True
        if self._head_timer is not None:
            self._head_timer.cancel()
            self._head_timer = None
        self.waiting.discard(self)
        if self.scheme == "https":
            self.transport.pause_reading()
        else:
            self.transport.close()
        self._expect_progress()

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
        if self._gone or self._let_go:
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
        self.let_go()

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

    def _expect_progress(self) -> None:
        if self._write_timer is None and not self._gone:
            self._stuck, self._stuck_since = self.pending(), self.loop.time()
            self._write_timer = self.loop.call_later(self.write_timeout / LOOKS, self._look)

    def _look(self) -> None:
        self._write_timer = None
        left, now = self.pending(), self.loop.time()
        if left < self._stuck:                # the client takes it, if slowly
            self._stuck, self._stuck_since = left, now
            self.unread.discard(self)
        still = now - self._stuck_since
        if (self._let_go and not left) or still >= self.write_timeout:
            self.cut()                        # all of it has arrived, or none of it for too long
            return
        self._write_timer = self.loop.call_later(self.write_timeout / LOOKS, self._look)
        if still >= self.write_timeout * STILL:
            self.unread.add(self)             # may cut the one that has stood still longest

    def pause_writing(self) -> None:
        super().pause_writing()
        self._expect_progress()

    def resume_writing(self) -> None:
        super().resume_writing()
        if self._write_timer is not None and not self._let_go:
            self._write_timer.cancel()
            self._write_timer = None
            self.unread.discard(self)

    def timeout_keep_alive_handler(self) -> None:
        """uvicorn's end of an idle connection: it closes. With an answer still on its
        way the connection is let go instead (see there)."""
        if not self.transport.is_closing() and self.pending():
            self.let_go()
        else:
            super().timeout_keep_alive_handler()


def protocol(*, head_timeout: float = HEAD_TIMEOUT, write_timeout: float = WRITE_TIMEOUT,
             max_waiting: int = MAX_WAITING, max_unread: int = MAX_UNREAD) -> type[GuardedProtocol]:
    """The protocol class for one server (`uvicorn.run(http=...)`)."""
    return type("GuardedProtocol", (GuardedProtocol,), {
        "head_timeout": head_timeout, "write_timeout": write_timeout, **_rows(max_waiting, max_unread)})


class Loop(asyncio.SelectorEventLoop):
    """asyncio's loop with two changes. A TLS handshake gets HEAD_TIMEOUT where the caller
    names no limit (uvicorn does not; asyncio's own is 60 s). And when the process has no
    file descriptor left for a new connection, the log gets one line at once and one a
    minute with the count, instead of asyncio's report with a traceback for each: that
    comes up to 2048 times per wake-up, and Python 3.15 cannot even write it in that
    state (measured: the log then holds "--- Logging error ---" alone, 278,155 times in
    under two minutes)."""

    handshake_timeout = HEAD_TIMEOUT

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.set_exception_handler(self._error)
        self._refused = 0
        self._refused_timer: asyncio.TimerHandle | None = None

    async def create_server(self, *args, ssl=None, ssl_handshake_timeout=None, **kwargs):
        if ssl is not None and ssl_handshake_timeout is None:
            ssl_handshake_timeout = self.handshake_timeout
        return await super().create_server(*args, ssl=ssl, ssl_handshake_timeout=ssl_handshake_timeout, **kwargs)

    def _error(self, loop: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        if (isinstance(exc, OSError) and exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM)
                and str(context.get("message", "")).startswith("socket.accept()")):
            if self._refused_timer is None:
                log.error("cannot accept new connections (%s); asyncio tries again every second",
                          exc.strerror or exc)
                self._refused_timer = self.call_later(REPORT_EVERY, self._report_refused)
            else:
                self._refused += 1
        else:
            self.default_exception_handler(context)

    def _report_refused(self) -> None:
        self._refused_timer = None
        if self._refused:
            log.error("could not accept new connections %d more times in the last minute", self._refused)
            self._refused = 0
            self._refused_timer = self.call_later(REPORT_EVERY, self._report_refused)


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
