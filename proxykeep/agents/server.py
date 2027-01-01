# SPDX-License-Identifier: GPL-3.0-or-later
"""The HTTPS port agents talk to: three requests, no pages, no sign-in, no cookies.

    POST /v1/pair     {"code", "token", "hostname", "version"}      200 {"name"}
    POST /v1/fetch    {"now", "hostname", "version"}                200 {"delivery", "sha256", "pem"} or 204
    POST /v1/report   {"delivery", "exit", "line", ...}             204
                      (the last two with "Authorization: Bearer <token>")

Everything else is 404, everything without a valid code or token 403 with the same text. It
runs beside the web application in a thread with an event loop of its own, so a page does not
wait for an agent nor the other way round, and only while there are agent targets. Limits:

- a body of at most MAX_BODY bytes within BODY_TIMEOUT seconds;
- at most MAX_REQUESTS requests at a time (then 503; the agent comes back by itself) and
  WORKERS of them in the database;
- idle connections, slow request heads and answers nobody takes as on the main port
  (web/connguard.py), counted separately.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import Engine

from proxykeep.agents import deliver, targets
from proxykeep.agents.vault import Identity, Vault
from proxykeep.config import Settings
from proxykeep.privdir import KeyStoreError

log = logging.getLogger("proxykeep.agents")

MAX_BODY = 8 * 1024
BODY_TIMEOUT = 5.0
MAX_REQUESTS = 64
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

    def __init__(self, engine: Engine, vault: Vault):
        self._engine, self._vault = engine, vault
        self._pool = ThreadPoolExecutor(WORKERS, thread_name_prefix="proxykeep-agent")
        self._running = 0
        self._refused, self._refused_at = 0, float("-inf")
        self._lock = threading.Lock()

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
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
            body = await _body(receive)
            address = scope["client"][0] if scope.get("client") else ""
            status, answer = await asyncio.get_running_loop().run_in_executor(
                self._pool, work, body, token.decode("ascii"), address)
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
        return 200, {"name": row.name}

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


async def _body(receive) -> dict:
    data = bytearray()
    try:
        async with asyncio.timeout(BODY_TIMEOUT):
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    raise _Bad(400)
                data += message.get("body", b"")
                if len(data) > MAX_BODY:
                    raise _Bad(413)
                if not message.get("more_body", False):
                    break
    except TimeoutError:
        raise _Bad(408) from None
    try:
        body = json.loads(data)
    except (ValueError, RecursionError):
        raise _Bad(400) from None
    if not isinstance(body, dict):
        raise _Bad(400)
    return body


async def _answer(send, status: int, body: dict | None = None) -> None:
    data = b"" if body is None else json.dumps(body).encode("ascii")
    headers = [(b"cache-control", b"no-store"), (b"connection", b"close")]
    if status != 204:
        headers += [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": data})


class AgentPort:
    """Starts and stops the listener. `error`: why it is not running although it should."""

    def __init__(self, settings: Settings, engine: Engine):
        self.vault = Vault(settings.data_dir)
        self.error: str | None = None
        self._settings, self._engine = settings, engine
        self._lock = threading.Lock()
        self._server = self._thread = self._api = None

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
        self._api = AgentApi(self._engine, self.vault)
        config = uvicorn.Config(self._api, log_config=None, access_log=False, proxy_headers=False,
                                server_header=False, http=connguard.protocol(), ws="none", lifespan="off",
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
                self._api.close()
            self._server = self._thread = self._api = None


def _listen(host: str, port: int) -> socket.socket:
    """Bound here and not by uvicorn, which ends the process when the port is taken."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(128)
    except BaseException:
        sock.close()
        raise
    sock.setblocking(False)
    return sock
