# SPDX-License-Identifier: GPL-3.0-or-later
"""The HTTPS port agents talk to: four requests, no pages, no sign-in, no cookies.

    GET  /agent       the script of the set-up line (agents/setup.py), the same for everybody
    POST /v1/pair     {"code", "token", "hostname", "version"}      200 {"name", "setup"}
    POST /v1/fetch    {"now", "hostname", "version"}                200 {"delivery", "sha256", "pem"} or 204
    POST /v1/report   {"delivery", "exit", "line", ...}             204
                      (fetch and report with "Authorization: Bearer <token>")

Everything else is 404, everything without a valid code or token 403 with the same text. It
runs beside the web application in a thread with an event loop of its own, so a page does not
wait for an agent nor the other way round, and only while there are agent targets. Limits:

- a body of at most MAX_BODY bytes within BODY_TIMEOUT seconds;
- at most MAX_REQUESTS requests at a time (then 503; the agent comes back by itself) and
  WORKERS of them in the database. A body comes with its head, so one that is not complete
  after GRACE seconds needs one of MAX_SLOW places: slow bodies cannot take all the room;
- idle connections, slow request heads and answers nobody takes as on the main port
  (web/connguard.py), counted separately.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import socket
import threading
import time

from sqlalchemy import Engine

from proxykeep.agents import deliver, setup, targets
from proxykeep.agents.vault import Identity, Vault
from proxykeep.config import Settings
from proxykeep.privdir import KeyStoreError

log = logging.getLogger("proxykeep.agents")

MAX_BODY = 8 * 1024
BODY_TIMEOUT = 5.0
GRACE = 0.5
MAX_REQUESTS = 64
MAX_SLOW = 32
WORKERS = 4
START_TIMEOUT = 10.0
STOP_TIMEOUT = 5
REFUSED_EVERY = 60.0            # seconds between two log lines about refused requests
SAID_RE = re.compile(r"[^A-Za-z0-9 ._:+-]")
BEARER_RE = re.compile(rb"Bearer ([A-Za-z0-9_-]{43})")


class _Bad(Exception):
    def __init__(self, status: int):
        self.status = status


class AgentApi:
    """The ASGI application."""

    def __init__(self, engine: Engine, vault: Vault, sha256: str):
        self._engine, self._vault, self._sha256 = engine, vault, sha256
        self._script = setup.Script()
        self._workers = asyncio.Semaphore(WORKERS)
        self._running = self._slow = 0
        self._refused, self._refused_at = 0, float("-inf")
        self._lock = threading.Lock()

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return
        if scope["path"] == "/agent" and scope["method"] in ("GET", "HEAD"):
            await self._send_script(scope, send)
            return
        work = {"/v1/pair": self._pair, "/v1/fetch": self._fetch, "/v1/report": self._report}.get(scope["path"])
        if work is None or scope["method"] != "POST":
            await _answer(send, 404)
            return
        if self._running >= MAX_REQUESTS:
            await _answer(send, 503)
            return
        self._running += 1
        try:
            token = b""
            if work != self._pair:
                sent = [v for k, v in scope["headers"] if k == b"authorization"]
                match = BEARER_RE.fullmatch(sent[0]) if len(sent) == 1 else None
                if match is None:
                    raise targets.Denied
                token = match.group(1)
            body = await self._body(receive)
            address = scope["client"][0] if scope.get("client") else ""
            async with self._workers:
                status, answer = await _in_thread(work, body, token.decode("ascii"), address)
        except asyncio.CancelledError:                  # ProxyKeep stops: uvicorn would log a traceback
            status, answer = 503, None
        except targets.Denied:
            self._note(scope)
            status, answer = 403, None
        except _Bad as exc:
            status, answer = exc.status, None
        except Exception as exc:  # noqa: BLE001 - never the text: it may quote what was sent
            log.error("a request of an agent failed (%s)", type(exc).__name__)
            status, answer = 500, None
        finally:
            self._running -= 1
        await _answer(send, status, answer)

    async def _send_script(self, scope, send) -> None:
        sent = [v for k, v in scope["headers"] if k == b"host"]
        text = self._script.text(sent[0].decode("latin-1"), self._sha256) if len(sent) == 1 else None
        if text is None:
            await _answer(send, 400)
            return
        await _reply(send, 200, b"text/x-shellscript; charset=utf-8", text.encode("utf-8"))

    def _note(self, scope) -> None:
        """One line for the first refused request and then at most one a minute."""
        address = scope["client"][0] if scope.get("client") else "unknown"
        with self._lock:
            now = time.monotonic()
            if now - self._refused_at < REFUSED_EVERY:
                self._refused += 1
                return
            more, self._refused, self._refused_at = self._refused, 0, now
        log.warning("agent refused from=%s: unknown code or token%s", address,
                    f" ({more} more since the last message)" if more else "")

    async def _body(self, receive) -> dict:
        data, slow = bytearray(), False
        try:
            async with asyncio.timeout(BODY_TIMEOUT):
                reading = asyncio.ensure_future(_read(receive, data))
                try:
                    done, _ = await asyncio.wait({reading}, timeout=GRACE)
                    if not done:
                        if self._slow >= MAX_SLOW:
                            raise _Bad(503)
                        self._slow, slow = self._slow + 1, True
                    await reading
                finally:
                    reading.cancel()
                    self._slow -= slow
        except TimeoutError:
            raise _Bad(408) from None
        try:
            body = json.loads(data)
        except (ValueError, RecursionError):
            raise _Bad(400) from None
        if not isinstance(body, dict):
            raise _Bad(400)
        return body

    # --- in a worker thread

    def _pair(self, body: dict, _token: str, address: str):
        code, token = body.get("code"), body.get("token")
        if not isinstance(code, str) or not isinstance(token, str):
            raise _Bad(400)
        row, fresh = targets.pair(self._engine, self._vault.store_id(), code, token, _agent(body, address))
        if fresh:
            deliver.close_open(self._engine, self._vault, row.id, deliver.RECONNECTED)
        log.info("agent of target %r connected from %s (%s)", row.name, address,
                 "new pairing" if fresh else "pairing kept")
        return 200, {"name": row.name, "setup": setup.decode(row.setup)}

    def _fetch(self, body: dict, token: str, address: str):
        target = targets.sign_in(self._engine, self._vault.store_id(), token, _agent(body, address))
        parcel = deliver.fetch(self._engine, self._vault, target, token, at_once=body.get("now") is True)
        if parcel is None:
            return 204, None
        log.info("delivery %d handed to the agent of target %r at %s", parcel.delivery_id, target.name, address)
        return 200, {"delivery": parcel.delivery_id, "sha256": parcel.sha256, "pem": parcel.payload.reveal()}

    def _report(self, body: dict, token: str, address: str):
        delivery_id, status, line = body.get("delivery"), body.get("exit"), body.get("line")
        if type(delivery_id) is not int or not 0 < delivery_id < 2**31 or type(status) is not int \
                or not -256 < status < 256 or not isinstance(line, str):
            raise _Bad(400)
        target = targets.sign_in(self._engine, self._vault.store_id(), token, _agent(body, address))
        outcome = deliver.report(self._engine, self._vault, target, delivery_id, status,
                                 line.encode("utf-8", "replace"))
        if outcome is not None:
            log.info("delivery %d to target %r: %s (%s)", delivery_id, target.name, outcome.color, outcome.kind)
        return 204, None


def _agent(body: dict, address: str) -> targets.Agent:
    def said(name: str) -> str:
        value = body.get(name)
        return SAID_RE.sub("?", value[:64]) if isinstance(value, str) else ""
    return targets.Agent(address, said("hostname"), said("version"))


async def _read(receive, data: bytearray) -> None:
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise _Bad(400)
        data += message.get("body", b"")
        if len(data) > MAX_BODY:
            raise _Bad(413)
        if not message.get("more_body", False):
            return


async def _in_thread(work, *args):
    """In a daemon thread of its own: one of a pool that waits for a silent database would keep
    the process from ending (measured), and requests are rare."""
    loop = asyncio.get_running_loop()
    future = loop.create_future()

    def settle(result, exc) -> None:
        if not future.done():
            future.set_exception(exc) if exc is not None else future.set_result(result)

    def run() -> None:
        result = exc = None
        try:
            result = work(*args)
        except Exception as e:  # noqa: BLE001 - handed on
            exc = e
        with contextlib.suppress(RuntimeError):             # the loop has ended meanwhile
            loop.call_soon_threadsafe(settle, result, exc)

    threading.Thread(target=run, name="proxykeep-agent", daemon=True).start()
    return await future


async def _answer(send, status: int, body: dict | None = None) -> None:
    await _reply(send, status, b"application/json", b"" if body is None else json.dumps(body).encode("ascii"))


async def _reply(send, status: int, kind: bytes, data: bytes) -> None:
    headers = [(b"cache-control", b"no-store"), (b"connection", b"close")]
    if status != 204:
        headers += [(b"content-type", kind), (b"content-length", str(len(data)).encode())]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": data})


class _OncePerMinute(logging.Filter):
    """The first line and then one a minute: what uvicorn says about requests that are no HTTP
    would otherwise let anybody fill the log."""

    def __init__(self):
        super().__init__()
        self._at = float("-inf")

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno >= logging.ERROR:
            return True
        now = time.monotonic()
        if now - self._at < REFUSED_EVERY:
            return False
        self._at = now
        return True


def _protocol(base: type) -> type:
    quiet = logging.Logger("proxykeep.agents.http")         # not registered: one per listener, one filter
    quiet.parent = log
    quiet.addFilter(_OncePerMinute())

    class AgentProtocol(base):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.logger = quiet

    return AgentProtocol


class AgentPort:
    """Starts and stops the listener. `error`: why it is not running although it should."""

    def __init__(self, settings: Settings, engine: Engine):
        self.vault = Vault(settings.data_dir)
        self.error: str | None = None
        self._settings, self._engine = settings, engine
        self._lock = threading.Lock()
        self._server = self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def identity(self) -> Identity:
        return self.vault.identity()

    def start_if_needed(self) -> bool:
        """At the start of ProxyKeep and after a target was added."""
        if not self._settings.agent_port:
            return False
        with self._engine.connect() as conn:
            if not targets.any_active(conn):
                return False
        return self.start()

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return True
            self.error = None
            try:
                identity = self.vault.identity()
                sock = _listen(self._settings.listen_host, self._settings.agent_port)
            except KeyStoreError as exc:
                self.error = f"identity: {exc.code}"
            except OSError as exc:
                self.error = f"port {self._settings.agent_port}: {exc.strerror or exc}"
            if self.error is None:
                self._run(identity, sock)
            if self.error is not None:
                log.error("the port for agents is not open (%s)", self.error)
                return False
            log.info("agents are served on port %d, certificate SHA-256 %s", sock.getsockname()[1], identity.sha256)
            return True

    def _run(self, identity: Identity, sock: socket.socket) -> None:
        import uvicorn

        from proxykeep.web import connguard
        config = uvicorn.Config(AgentApi(self._engine, self.vault, identity.sha256), log_config=None, access_log=False,
                                proxy_headers=False, server_header=False,
                                http=_protocol(connguard.protocol()), ws="none", lifespan="off",
                                loop="proxykeep.web.connguard:new_loop", ssl_certfile=identity.path,
                                timeout_graceful_shutdown=STOP_TIMEOUT - 2)
        server = self._server = uvicorn.Server(config)

        def work() -> None:
            try:
                server.run(sockets=[sock])
            except BaseException as exc:  # noqa: BLE001 - also SystemExit, which a thread would swallow
                log.error("the port for agents ended (%s)", type(exc).__name__)
            finally:
                sock.close()

        self._thread = threading.Thread(target=work, name="proxykeep-agents", daemon=True)
        self._thread.start()
        end = time.monotonic() + START_TIMEOUT
        while not server.started and self._thread.is_alive() and time.monotonic() < end:
            time.sleep(0.01)
        if not server.started:
            server.should_exit = True
            self.error = "the server did not start"

    def stop(self) -> None:
        with self._lock:
            if self._server is not None:
                self._server.should_exit = True
                self._thread.join(STOP_TIMEOUT)
            self._server = self._thread = None


def _listen(host: str, port: int) -> socket.socket:
    """Bound here and not by uvicorn, which ends the process when the port is taken."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)     # as asyncio does for the main port
        sock.bind((host, port))
        sock.listen(128)
    except BaseException:
        sock.close()
        raise
    sock.setblocking(False)
    return sock
