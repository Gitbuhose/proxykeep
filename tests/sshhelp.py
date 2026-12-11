# SPDX-License-Identifier: GPL-3.0-or-later
"""A receiver for SSH pushes in the test suite: a real asyncssh server in a thread of its
own, whose answer a test sets."""

from __future__ import annotations

import asyncio
import threading

from proxykeep import sshpush

asyncssh = sshpush._asyncssh()

OK_LINE = b"ok 2027-06-25T12:00:00Z " + b"ab" * 32 + b"\n"


class Receiver:
    """An SSH server; `answer(command, stdin) -> (exit, stdout)` decides what it says.
    Records the command asked for and what came on stdin."""

    def __init__(self, keys=("ed25519", "rsa"), refuse_session=False):
        self.host_ed = asyncssh.generate_private_key("ssh-ed25519")
        self.host_rsa = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
        self.host_keys = [{"ed25519": self.host_ed, "rsa": self.host_rsa}[k] for k in keys]
        self.stderr_bytes = 0
        self.abort_after_read = False
        self.refuse_session = refuse_session       # sign-in works, no session channel
        self.eof_first = 0.0                       # end the output, then the exit status this much later
        self.client = asyncssh.generate_private_key("ssh-ed25519")
        self.answer = lambda command, data: (0, OK_LINE)
        self.read_stdin = True
        self.delay = 0.0
        self.stream = False
        self.commands: list[str | None] = []
        self.received: list[bytes] = []
        self.sessions = 0
        self.loop = asyncio.new_event_loop()
        self.port = 0
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(10)

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_until_complete(self._start())
        self._ready.set()
        self.loop.run_forever()

    async def _start(self):
        rec = self

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def session_requested(self):
                return not rec.refuse_session

        async def handle(proc):
            rec.sessions += 1
            rec.commands.append(proc.command)
            data = b""
            if rec.read_stdin:
                data = await proc.stdin.read()
            rec.received.append(data)
            if rec.abort_after_read:
                proc.channel.get_connection().abort()
                return
            if rec.stderr_bytes:
                proc.stderr.write(b"e" * rec.stderr_bytes)
            while rec.stream:                                # an answer that never ends
                proc.stdout.write(b"x" * 65536)
                await proc.stdout.drain()
            if rec.delay:
                await asyncio.sleep(rec.delay)
            status, out = rec.answer(proc.command, data)
            if out:
                proc.stdout.write(out)
            if rec.eof_first:
                proc.stdout.write_eof()
                await asyncio.sleep(rec.eof_first)
            proc.exit(status)

        self.server = await asyncssh.create_server(
            Server, "127.0.0.1", 0, server_host_keys=self.host_keys,
            authorized_client_keys=asyncssh.import_authorized_keys(self.client.export_public_key().decode()),
            process_factory=None if self.refuse_session else handle, encoding=None)
        self.port = self.server.sockets[0].getsockname()[1]

    def stop(self):
        async def down():
            self.server.close()
            tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        asyncio.run_coroutine_threadsafe(down(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(5)

    def target(self, host_key=None, user="root") -> sshpush.Target:
        key = host_key or self.host_ed
        line = key.export_public_key("openssh").decode().split()
        return sshpush.Target("ck", "127.0.0.1", self.port, user, f"{line[0]} {line[1]}")

    def client_key(self, key=None) -> sshpush.ClientKey:
        key = key or self.client
        return sshpush.ClientKey(key, "", key.get_fingerprint("sha256"))


def answer_for(data: bytes, word: str = "ok", not_after=None) -> bytes:
    """The line a real receiver gives for the bundle it got: expiry and SHA-256 (DER) of the
    first certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    cert = x509.load_pem_x509_certificate(data)
    when = not_after or cert.not_valid_after_utc
    return f"{word} {when:%Y-%m-%dT%H:%M:%SZ} {cert.fingerprint(hashes.SHA256()).hex()}\n".encode()


def real_answer(command, data):
    return 0, answer_for(data)
