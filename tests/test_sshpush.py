# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage 3b: pushing chain and key to an SSH target (sshpush), against a real asyncssh
server in a thread of its own – the receiver side of the contract in docs/design.md."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import threading
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from proxykeep import sshpush
from proxykeep.secret import Secret

from certgen import chain_pem, key_pem, leaf, pem

asyncssh = sshpush._asyncssh()

OK_LINE = b"ok 2027-06-25T12:00:00Z " + b"ab" * 32 + b"\n"


class Receiver:
    """An SSH server; `answer(command, stdin) -> (exit, stdout)` decides what it says.
    Records the command asked for and what came on stdin."""

    def __init__(self):
        self.host_ed = asyncssh.generate_private_key("ssh-ed25519")
        self.host_rsa = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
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

        async def handle(proc):
            rec.sessions += 1
            rec.commands.append(proc.command)
            data = b""
            if rec.read_stdin:
                data = await proc.stdin.read()
            rec.received.append(data)
            while rec.stream:                                # an answer that never ends
                proc.stdout.write(b"x" * 65536)
                await proc.stdout.drain()
            if rec.delay:
                await asyncio.sleep(rec.delay)
            status, out = rec.answer(proc.command, data)
            if out:
                proc.stdout.write(out)
            proc.exit(status)

        self.server = await asyncssh.create_server(
            Server, "127.0.0.1", 0, server_host_keys=[self.host_ed, self.host_rsa],
            authorized_client_keys=asyncssh.import_authorized_keys(self.client.export_public_key().decode()),
            process_factory=handle, encoding=None)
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


@pytest.fixture
def rec(monkeypatch):
    for name in ("SSH_AUTH_SOCK", "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    r = Receiver()
    yield r
    r.stop()


@pytest.fixture(scope="module")
def payload() -> Secret:
    return sshpush.bundle(pem(leaf()), chain_pem(), Secret(key_pem("ec")))


# --- answers -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("status", "out", "color", "kind"), [
    (0, OK_LINE, "green", "ok"),
    (0, b"unchanged 2027-06-25T12:00:00Z " + b"cd" * 32 + b"\r\n", "green", "unchanged"),
    (1, b"refused: the names do not cover ck.example.org\n", "red", "refused"),
    (1, b"refused: no complete input within 30 s\n", "yellow", "retry"),
    (2, b"error: TLS_CERT_FILE is not set\n", "red", "error"),
    (2, b"error: installing did not finish within 30 s (another delivery holds the folder)\n", "yellow", "retry"),
    (0, b"ok\n", "red", "unparsed"),
    (0, b"OK 2027-06-25T12:00:00Z " + b"ab" * 32 + b"\n", "red", "unparsed"),
    (0, OK_LINE + b"second line\n", "red", "unparsed"),
    (0, b"", "red", "unparsed"),
    (1, b"", "red", "unparsed"),
    (1, b"error: wrong code\n", "red", "unparsed"),
    (2, b"refused: wrong code\n", "red", "unparsed"),
    (1, b"refused: no complete input within 30 s\nmore\n", "red", "unparsed"),
    (1, b"refused: two\nlines\n", "red", "unparsed"),
    (3, b"whatever\n", "yellow", "transport"),
    (255, b"", "yellow", "transport"),
    (None, b"", "yellow", "transport"),
])
def test_interpret_table(status, out, color, kind):
    o = sshpush.interpret(status, out)
    assert (o.color, o.kind) == (color, kind)


def test_interpret_ok_values():
    o = sshpush.interpret(0, OK_LINE)
    assert o.sha256 == "ab" * 32
    assert o.not_after.isoformat() == "2027-06-25T12:00:00+00:00"
    assert o.line == OK_LINE.decode().strip()


def test_line_cleaned_and_cut():
    o = sshpush.interpret(1, b"refused: \x1b[31mred\x07 " + "ü".encode() + b"x" * 300 + b"\n")
    assert o.kind == "refused"
    assert "\x1b" not in o.line and "\x07" not in o.line and "ü" not in o.line
    assert len(o.line) == sshpush.LINE_MAX
    assert o.line.startswith("refused: ?[31mred? ?")


# --- pushing ------------------------------------------------------------------------------------

def test_push_ok_sends_bundle_with_command_false(rec, payload):
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind, o.exit_status) == ("green", "ok", 0)
    assert rec.commands == ["false"]
    assert rec.received == [payload.reveal().encode()]       # stdin closed: read() returned


@pytest.mark.parametrize(("status", "out", "color", "kind"), [
    (1, b"refused: older than the installed certificate\n", "red", "refused"),
    (1, b"refused: no complete input within 30 s\n", "yellow", "retry"),
    (2, b"error: unexpected OSError: boom\n", "red", "error"),
    (7, b"", "yellow", "transport"),
])
def test_push_answers(rec, payload, status, out, color, kind):
    rec.answer = lambda command, data: (status, out)
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind, o.exit_status) == (color, kind, status)


def test_target_without_forced_command_gets_false(rec, payload):
    """Without a forced command the target runs `false`: it reads nothing, exit 1 and no
    line – red, and the bundle reached no program (measured: write → BrokenPipeError)."""
    rec.read_stdin = False
    rec.answer = lambda command, data: (1, b"") if command == "false" else (0, OK_LINE)
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind) == ("red", "unparsed")
    assert rec.received == [b""]


def test_pinned_rsa_host_key_is_negotiated(rec, payload):
    """The server has an Ed25519 and an RSA key; a target pinned to RSA must get the RSA
    key offered, not fail on Ed25519."""
    o = sshpush.push(rec.target(rec.host_rsa), rec.client_key(), payload)
    assert o.kind == "ok"


def test_other_host_key_is_red_and_nothing_sent(rec, payload):
    other = asyncssh.generate_private_key("ssh-ed25519")
    o = sshpush.push(rec.target(other), rec.client_key(), payload)
    assert (o.color, o.kind, o.sent) == ("red", "host_key", False)
    assert rec.sessions == 0


def test_broken_pinned_key_is_red(rec, payload):
    t = rec.target()
    t = sshpush.Target(t.name, t.host, t.port, t.user, "ssh-ed25519 not-base64")
    assert sshpush.push(t, rec.client_key(), payload).kind == "host_key"


def test_unknown_client_key_is_red(rec, payload):
    o = sshpush.push(rec.target(), rec.client_key(asyncssh.generate_private_key("ssh-ed25519")), payload)
    assert (o.color, o.kind, o.sent) == ("red", "auth", False)
    assert rec.sessions == 0


def test_closed_port_is_yellow_unreachable(payload):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    key = asyncssh.generate_private_key("ssh-ed25519")
    line = key.export_public_key().decode().split()
    t = sshpush.Target("x", "127.0.0.1", port, "root", f"{line[0]} {line[1]}")
    o = sshpush.push(t, sshpush.ClientKey(key, "", ""), payload)
    assert (o.color, o.kind, o.sent) == ("yellow", "unreachable", False)


def test_silent_port_hits_connect_timeout(monkeypatch, payload):
    """A port that accepts but never sends a banner: the connect deadline, not the push one."""
    monkeypatch.setattr(sshpush, "CONNECT_TIMEOUT", 0.5)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    try:
        key = asyncssh.generate_private_key("ssh-ed25519")
        line = key.export_public_key().decode().split()
        t = sshpush.Target("x", "127.0.0.1", s.getsockname()[1], "root", f"{line[0]} {line[1]}")
        start = time.monotonic()
        o = sshpush.push(t, sshpush.ClientKey(key, "", ""), payload)
        assert (o.color, o.kind) == ("yellow", "unreachable")
        assert time.monotonic() - start < 3
    finally:
        s.close()


def test_slow_receiver_hits_push_deadline(rec, monkeypatch, payload):
    monkeypatch.setattr(sshpush, "PUSH_DEADLINE", 1.0)
    rec.delay = 5
    start = time.monotonic()
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind, o.sent) == ("yellow", "timeout", True)
    assert time.monotonic() - start < 3


def test_deadline_default_covers_receiver_limits():
    """The receiver may take 30 s for the input and 30 s to check and write."""
    assert sshpush.PUSH_DEADLINE >= 30 + 30 + sshpush.CONNECT_TIMEOUT
    assert sshpush.CONNECT_TIMEOUT == 5


def test_oversized_answer_is_red(rec, payload):
    rec.answer = lambda command, data: (0, b"ok " + b"x" * 20000)
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind) == ("red", "unparsed")
    assert len(o.line) <= sshpush.LINE_MAX


def test_endless_answer_is_cut_off_early(rec, payload, monkeypatch):
    """A receiver that keeps writing: ProxyKeep stops after MAX_ANSWER bytes, it does not
    read until the deadline."""
    monkeypatch.setattr(sshpush, "PUSH_DEADLINE", 4.0)
    rec.stream = True
    start = time.monotonic()
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind) == ("red", "unparsed")
    assert time.monotonic() - start < 2
    rec.stream = False


def test_options_use_only_the_given_key_and_pin():
    """No agent, no ssh config, no known_hosts file, no other way to sign in. The agent is
    not used anyway while client_keys is given; agent_path=None keeps it that way."""
    key = asyncssh.generate_private_key("ssh-ed25519")
    opts = sshpush._options(asyncssh, key, key.convert_to_public())
    assert opts["client_keys"] == [key] and opts["known_hosts"][0][0] == key.convert_to_public()
    assert opts["config"] is None and opts["agent_path"] is None
    assert opts["agent_forwarding"] is False and opts["password"] is None
    assert opts["kbdint_auth"] is False and opts["gss_auth"] is False and opts["host_based_auth"] is False
    assert opts["connect_timeout"] == sshpush.CONNECT_TIMEOUT


def test_key_never_logged_or_returned(rec, payload, caplog):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("asyncssh").setLevel(logging.DEBUG)
    try:
        asyncssh.set_debug_level(2)
        o = sshpush.push(rec.target(), rec.client_key(), payload)
    finally:
        asyncssh.set_debug_level(1)
    key_body = payload.reveal().split("PRIVATE KEY-----")[1].split("-----END")[0].strip().splitlines()[0]
    assert key_body not in caplog.text
    assert key_body not in repr(o)
    assert "push to target 'ck': green (ok)" in caplog.text


def test_no_agent_config_or_known_hosts_used(rec, payload, monkeypatch, tmp_path):
    """A broken agent socket, ssh config and known_hosts in HOME change nothing."""
    monkeypatch.setenv("SSH_AUTH_SOCK", str(tmp_path / "no-agent"))
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "config").write_text("Host *\n  Port 1\n  User nobody\n  ProxyCommand false\n")
    (tmp_path / ".ssh" / "known_hosts").write_text("[127.0.0.1]:1 ssh-ed25519 AAAA\n")
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert o.kind == "ok"


# --- limits --------------------------------------------------------------------------------------

def test_limits_pass_for_a_normal_bundle(payload):
    assert sshpush.limits_problem(payload) is None


def test_limits_too_large():
    big = sshpush.bundle(pem(leaf()), chain_pem() * 2 + "\n" * (70 * 1024), Secret(key_pem("ec")))
    assert sshpush.limits_problem(big).key == "ssh_large"


def test_limits_too_many_certificates():
    many = sshpush.bundle(pem(leaf()), chain_pem() * 8, Secret(key_pem("ec")))
    assert sshpush.limits_problem(many).key == "ssh_blocks"
    eight = sshpush.bundle(pem(leaf()), chain_pem() * 7, Secret(key_pem("ec")))
    assert sshpush.limits_problem(eight) is None


def _key(k) -> Secret:
    return Secret(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()).decode())


@pytest.fixture(scope="module")
def rsa_4160():
    return rsa.generate_private_key(65537, 4160)


def test_limits_key_types(rsa_4160):
    def problem(k):
        return sshpush.limits_problem(sshpush.bundle(pem(leaf()), None, _key(k)))
    assert problem(ec.generate_private_key(ec.SECP384R1())) is None
    assert problem(rsa.generate_private_key(65537, 2048)) is None
    assert problem(rsa_4160).key == "ssh_key"
    assert problem(ec.generate_private_key(ec.SECP521R1())).key == "ssh_key"
    assert problem(ed25519.Ed25519PrivateKey.generate()).key == "ssh_key"
    assert sshpush.limits_problem(Secret(pem(leaf()))).key == "ssh_key"


def test_bundle_order_and_newlines():
    b = sshpush.bundle("LEAF", "CHAIN\n", Secret("KEY"))
    assert b.reveal() == "LEAF\nCHAIN\nKEY\n"
    assert repr(b) == "<redacted>"


# --- keys ----------------------------------------------------------------------------------------

def _write(tmp_path, key, passphrase=None, fmt="openssh", mode=0o600):
    path = tmp_path / "ssh_key"
    path.write_bytes(key.export_private_key(fmt, passphrase=passphrase))
    os.chmod(path, mode)
    return str(path)


def test_client_key_ed25519(tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519")
    ck = sshpush.load_client_key(_write(tmp_path, key))
    assert ck.public.startswith("ssh-ed25519 AAAA") and ck.public.endswith(" proxykeep")
    assert ck.fingerprint == key.get_fingerprint("sha256")
    assert "PRIVATE" not in repr(ck) and ck.fingerprint in repr(ck)


@pytest.mark.parametrize(("setup", "code"), [
    ("none", "missing"), ("absent", "unreadable"), ("rsa", "type"), ("encrypted", "encrypted"),
    ("garbage", "invalid"),
])
def test_client_key_errors(tmp_path, setup, code):
    path = None
    if setup == "absent":
        path = str(tmp_path / "nope")
    elif setup == "rsa":
        path = _write(tmp_path, asyncssh.generate_private_key("ssh-rsa", key_size=2048))
    elif setup == "encrypted":
        # PKCS#8: an encrypted OpenSSH-format key needs bcrypt to write; reading one made by
        # ssh-keygen -N pw gives the same "passphrase" error without bcrypt (measured)
        path = _write(tmp_path, asyncssh.generate_private_key("ssh-ed25519"), passphrase="pw", fmt="pkcs8-pem")
    elif setup == "garbage":
        (tmp_path / "k").write_text("not a key")
        path = str(tmp_path / "k")
    with pytest.raises(sshpush.ClientKeyError) as exc:
        sshpush.load_client_key(path)
    assert exc.value.code == code


def test_scan_offers_ed25519_first(rec):
    s = sshpush.scan_host_key("127.0.0.1", rec.port)
    assert s.host_key.startswith("ssh-ed25519 ")
    assert s.fingerprint == rec.host_ed.get_fingerprint("sha256")
    assert rec.sessions == 0


def test_scan_unreachable_is_none():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert sshpush.scan_host_key("127.0.0.1", port) is None


@pytest.mark.parametrize(("text", "ok"), [
    ("ssh-ed25519 {b64} root@ck", True),
    ("  ssh-ed25519 {b64}  ", True),
    ("ssh-ed25519", False),
    ("ssh-ed25519 {b64}\nssh-ed25519 {b64}", False),
    ("", False),
    ("ssh-dss AAAAB3NzaC1kc3M=", False),
])
def test_parse_host_key(rec, text, ok):
    b64 = rec.host_ed.export_public_key().decode().split()[1]
    parsed = sshpush.parse_host_key(text.format(b64=b64))
    assert (parsed is not None) == ok
    if ok:
        assert parsed == (f"ssh-ed25519 {b64}", rec.host_ed.get_fingerprint("sha256"))


def test_asyncssh_held_at_warning():
    """asyncssh's INFO lines name every connection, channel and sign-in; ProxyKeep logs one
    line per push itself."""
    from proxykeep import logsetup
    logging.getLogger("asyncssh").setLevel(logging.NOTSET)
    logsetup.setup()
    assert logging.getLogger("asyncssh").level == logging.WARNING
