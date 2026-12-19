# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage 3b: pushing chain and key to an SSH target (sshpush), against a real asyncssh
server in a thread of its own – the receiver side of the contract in docs/design.md."""

from __future__ import annotations

import logging
import os
import select
import socket
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from sshhelp import OK_LINE, asyncssh

from proxykeep import sshpush
from proxykeep.secret import Secret

from certgen import chain_pem, key_pem, leaf, pem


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
    (0, b"ok 2027-02-30T00:00:00Z " + b"ab" * 32 + b"\n", "red", "unparsed"),
    (0, b"unchanged 2027-13-01T00:00:00Z " + b"ab" * 32 + b"\n", "red", "unparsed"),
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
    assert sshpush.PUSH_DEADLINE >= 30 + 30 + sshpush.CONNECT_BUDGET
    assert sshpush.CONNECT_TIMEOUT == 5 and sshpush.CONNECT_BUDGET >= sshpush.CONNECT_TIMEOUT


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
    """Also with ProxyKeep's log at DEBUG and asyncssh at its loudest level (3 dumps every
    packet as hex and ASCII): asyncssh stays at WARNING, so nothing of the key shows."""
    from proxykeep import logsetup
    root, ssh_logger = logging.getLogger(), logging.getLogger("asyncssh")
    before, handlers = (root.level, ssh_logger.level), list(root.handlers)
    caplog.set_level(logging.DEBUG)
    logsetup.setup("DEBUG")
    asyncssh.set_debug_level(3)
    try:
        o = sshpush.push(rec.target(), rec.client_key(), payload)
    finally:
        asyncssh.set_debug_level(1)
        root.setLevel(before[0])
        ssh_logger.setLevel(before[1])
        root.handlers[:] = handlers          # logsetup's handler writes to this test's captured stdout
    key_lines = payload.reveal().split("PRIVATE KEY-----")[1].split("-----END")[0].split()
    text = caplog.text
    assert "PRIVATE KEY" not in text
    for line in key_lines:
        for i in range(0, len(line) - 8, 8):
            assert line[i:i + 8] not in text                      # also not as the ASCII column of a dump
    assert key_lines[0][:16].encode().hex() not in text.replace(" ", "")
    assert key_lines[0][:16] not in repr(o)
    assert "push to target 'ck': green (ok)" in text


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
    assert sshpush.limits_problem(Secret(pem(leaf()))).key == "ssh_form"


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
    root, handlers, level = logging.getLogger(), list(logging.getLogger().handlers), logging.getLogger().level
    logging.getLogger("asyncssh").setLevel(logging.NOTSET)
    try:
        logsetup.setup()
        assert logging.getLogger("asyncssh").level == logging.WARNING
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)


# --- review findings (PR #35) ----------------------------------------------------------------------

@pytest.fixture
def rsa_only(monkeypatch):
    for name in ("SSH_AUTH_SOCK", "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    import sshhelp
    r = sshhelp.Receiver(keys=("rsa",))
    yield r
    r.stop()


def test_host_key_of_another_type_is_red(rsa_only, payload):
    """The target now has only an RSA key, the pin is Ed25519: a changed host key (red),
    not "unreachable". asyncssh says KeyExchangeFailed or, when the server's close comes
    first, ConnectionLost (5 of 60 in review): every one of 20 tries must be red."""
    for _ in range(20):
        o = sshpush.push(rsa_only.target(rsa_only.host_ed), rsa_only.client_key(), payload)
        assert (o.color, o.kind, o.sent) == ("red", "host_key", False)
    assert rsa_only.sessions == 0


def test_rsa_pin_never_offers_sha1():
    key = asyncssh.generate_private_key("ssh-rsa", key_size=2048).convert_to_public()
    algs = sshpush.host_key_algs(key)
    assert algs and "ssh-rsa" not in algs and all(a.startswith("rsa-sha2-") for a in algs)
    ed = asyncssh.generate_private_key("ssh-ed25519").convert_to_public()
    assert sshpush.host_key_algs(ed) == ["ssh-ed25519"]


def test_small_rsa_host_key_is_refused():
    small = " ".join(asyncssh.generate_private_key("ssh-rsa", key_size=1024).export_public_key().decode().split()[:2])
    big = " ".join(asyncssh.generate_private_key("ssh-rsa", key_size=2048).export_public_key().decode().split()[:2])
    assert sshpush.parse_host_key(small) is None
    assert sshpush.parse_host_key(big) is not None


def test_options_trust_no_x509_files():
    """Without these asyncssh reads ~/.ssh/ca-bundle.crt and ~/.ssh/crt/ and, with pyOpenSSL,
    accepts an X.509 host certificate of such a CA instead of the pinned key."""
    key = asyncssh.generate_private_key("ssh-ed25519")
    opts = sshpush._options(asyncssh, key, key.convert_to_public())
    assert opts["x509_trusted_certs"] is None and opts["x509_trusted_cert_paths"] is None
    assert opts["server_host_key_algs"] == ["ssh-ed25519"]


def test_x509_host_certificate_is_not_trusted(monkeypatch, tmp_path, payload):
    """The attack from the review, where pyOpenSSL is there (not in the image). Two guards
    each stop it: the X.509 options and the pinned key's algorithms (measured: green with
    both removed, refused with either one)."""
    from asyncssh import public_key
    if not public_key._x509_available:
        pytest.skip("pyOpenSSL not installed")
    import asyncio
    import threading
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    ca = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
    (tmp_path / ".ssh" / "ca-bundle.crt").write_bytes(
        ca.generate_x509_ca_certificate(ca, "CN=evil-ca").export_certificate("pem"))
    host = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    cert = ca.generate_x509_host_certificate(host, "CN=127.0.0.1", "CN=evil-ca", principals=["127.0.0.1"])
    got, port, ready, loop = [], [], threading.Event(), asyncio.new_event_loop()

    async def handle(proc):
        got.append(await proc.stdin.read())
        proc.exit(0)

    class Open(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    async def start():
        srv = await asyncssh.create_server(Open, "127.0.0.1", 0, server_host_keys=[(host, cert)],
                                           process_factory=handle, encoding=None)
        port.append(srv.sockets[0].getsockname()[1])

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(start())
        ready.set()
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    ready.wait(10)
    pinned = asyncssh.generate_private_key("ecdsa-sha2-nistp256").export_public_key().decode().split()
    t = sshpush.Target("t", "127.0.0.1", port[0], "root", f"{pinned[0]} {pinned[1]}")
    o = sshpush.push(t, sshpush.ClientKey(asyncssh.generate_private_key("ssh-ed25519"), "", ""), payload)
    loop.call_soon_threadsafe(loop.stop)
    assert o.sent is False and got == []


def test_slow_resolver_stays_within_the_connect_deadline(monkeypatch, payload):
    import time as _time
    monkeypatch.setattr(sshpush, "CONNECT_TIMEOUT", 0.5)

    def hang(*args, **kwargs):
        _time.sleep(3)
        raise OSError("too late")

    monkeypatch.setattr(sshpush.socket, "getaddrinfo", hang)
    key = asyncssh.generate_private_key("ssh-ed25519")
    line = key.export_public_key().decode().split()
    t = sshpush.Target("x", "ck.example.org", 22, "root", f"{line[0]} {line[1]}")
    start = time.monotonic()
    assert sshpush.push(t, sshpush.ClientKey(key, "", ""), payload).kind == "unreachable"
    assert sshpush.scan_host_key("ck.example.org", 22) is None
    assert time.monotonic() - start < 2


def test_resolve_keeps_addresses():
    assert sshpush.resolve("198.51.100.45", 22, 1) == ["198.51.100.45"]
    assert sshpush.resolve("2001:db8::45", 22, 1) == ["2001:db8::45"]
    assert sshpush.resolve("fe80::1%lo", 22, 1) == ["fe80::1%lo"]        # the scope stays
    assert set(sshpush.resolve("localhost", 22, 5)) <= {"127.0.0.1", "::1"}


REAL_GETADDRINFO = socket.getaddrinfo


def only_for(name, answer):
    """A getaddrinfo that makes up the addresses of one name and asks the real one for the rest:
    asyncssh 2.25 looks up the addresses it is given itself (with `family=`)."""
    def fake(host, port, *args, **kwargs):
        return answer(port) if host == name else REAL_GETADDRINFO(host, port, *args, **kwargs)
    return fake


def test_resolve_puts_ipv4_first(monkeypatch):
    def fake(host, port, type=0):  # noqa: A002
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::45", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.45", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.45", port))]
    monkeypatch.setattr(sshpush.socket, "getaddrinfo", fake)
    assert sshpush.resolve("ck.example.org", 22, 1) == ["198.51.100.45", "2001:db8::45"]


def test_push_tries_the_next_address(rec, payload, monkeypatch):
    """The first address has no SSH server (refused): the second one is used."""
    fake = only_for("ck.example.org", lambda port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.2", port)),
                                                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))])
    monkeypatch.setattr(sshpush.socket, "getaddrinfo", fake)
    t = rec.target()
    t = sshpush.Target(t.name, "ck.example.org", t.port, t.user, t.host_key)
    assert sshpush.push(t, rec.client_key(), payload).kind == "ok"
    assert sshpush.scan_host_key("ck.example.org", rec.port).fingerprint == rec.host_ed.get_fingerprint("sha256")


def test_scan_ignores_client_keys_in_home(rec, monkeypatch, tmp_path):
    """HOME is /data in the image: a broken ~/.ssh/id_ed25519 there must not matter."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ed25519").write_text("garbage")
    assert sshpush.scan_host_key("127.0.0.1", rec.port) is not None


@pytest.mark.parametrize(("host", "port", "user"), [
    ("127.0.0.1", 70000, "root"), ("127.0.0.1", 0, "root"), ("127.0.0.1", 22, ""), ("127.0.0.1", 22, "ro\x00ot"),
    ("ck\x00.example.org", 22, "root"), ("a" * 64 + ".example.org", 22, "root"),
])
def test_bad_target_values_are_an_outcome(payload, host, port, user):
    key = asyncssh.generate_private_key("ssh-ed25519")
    line = key.export_public_key().decode().split()
    o = sshpush.push(sshpush.Target("x", host, port, user, f"{line[0]} {line[1]}"), sshpush.ClientKey(key, "", ""),
                     payload)
    assert o.sent is False and o.color in ("red", "yellow")
    if host != "127.0.0.1" or not 1 <= port <= 65535:       # the scan uses no user: only host and port count
        assert sshpush.scan_host_key(host, port) is None


def test_stderr_flood_does_not_block(rec, payload, monkeypatch):
    """stderr goes nowhere: a receiver that writes megabytes there still gets its answer read."""
    monkeypatch.setattr(sshpush, "PUSH_DEADLINE", 10.0)
    rec.stderr_bytes = 4 * 1024 * 1024
    start = time.monotonic()
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert o.kind == "ok" and time.monotonic() - start < 5


def test_connection_lost_after_sending_is_yellow(rec, payload):
    rec.abort_after_read = True
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind, o.sent) == ("yellow", "lost", True)


def test_session_refused_is_red(payload):
    import sshhelp
    r = sshhelp.Receiver(refuse_session=True)
    try:
        o = sshpush.push(r.target(), r.client_key(), payload)
    finally:
        r.stop()
    assert (o.color, o.kind, o.sent) == ("red", "session", False)


def _bundle(*parts):
    return Secret("".join(p if p.endswith("\n") else p + "\n" for p in parts))


@pytest.mark.parametrize("make", [
    lambda: _bundle(pem(leaf()), key_pem("ec"), key_pem("ec")),                                    # two keys
    lambda: _bundle(key_pem("ec")),                                                                # no certificate
    lambda: _bundle(pem(leaf()), "-----BEGIN DH PARAMETERS-----\nAA==\n-----END DH PARAMETERS-----", key_pem("ec")),
    lambda: _bundle(pem(leaf()), "-----BEGIN certificate-----\nAA==\n-----END certificate-----", key_pem("ec")),
    lambda: _bundle(pem(leaf()), key_pem("ec"), "\ud800"),                                         # not ASCII
    lambda: _bundle(pem(leaf()), "-----begin CERTIFICATE-----\nAA==\n-----end CERTIFICATE-----", key_pem("ec")),
    lambda: _bundle(pem(leaf()), "some text", key_pem("ec")),                                      # between blocks
    lambda: _bundle(pem(leaf()), key_pem("ec"), "trailing"),
    lambda: _bundle(pem(leaf()), "\x0b\x1c", key_pem("ec")),                                     # odd white space
    lambda: _bundle(pem(leaf()), "-----BEGIN CERTIFICATE-----\nAA==", key_pem("ec")),              # not closed
])
def test_limits_form(make):
    assert sshpush.limits_problem(make()).key == "ssh_form"


def test_limits_checks_the_key_block_that_is_sent(rsa_small):
    """A certificate block whose body holds a valid key text, then a weak key: the weak one
    is the one counted and sent, so it is the one checked."""
    good = key_pem("ec").strip()
    fake = "-----BEGIN CERTIFICATE-----\n" + good + "\n-----END CERTIFICATE-----"
    assert sshpush.limits_problem(_bundle(pem(leaf()), fake, _key(rsa_small).reveal())).key == "ssh_key"


@pytest.fixture(scope="module")
def rsa_small():
    return rsa.generate_private_key(65537, 1024)


def test_limits_key_anywhere_is_fine():
    assert sshpush.limits_problem(_bundle(key_pem("ec"), pem(leaf()), chain_pem())) is None


def test_limits_long_list_stops_early():
    many = _bundle(pem(leaf()) * 2000, key_pem("ec"))
    start = time.monotonic()
    assert sshpush.limits_problem(many).key in ("ssh_large", "ssh_blocks")
    assert time.monotonic() - start < 1


def test_exit_status_after_end_of_output(rec, payload):
    """A receiver whose exit status comes after the end of its output: ProxyKeep waits for
    the channel to close before it reads the status."""
    rec.eof_first = 0.5
    o = sshpush.push(rec.target(), rec.client_key(), payload)
    assert (o.color, o.kind, o.exit_status) == ("green", "ok", 0)


def test_client_key_mode_is_reported(tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519")
    assert sshpush.load_client_key(_write(tmp_path, key, mode=0o600)).loose is False
    assert sshpush.load_client_key(_write(tmp_path, key, mode=0o644)).loose is True


# --- review findings, third round ------------------------------------------------------------------

def _lose_first_connect(monkeypatch):
    """The first asyncssh.connect ends with a lost connection, as a passing drop would."""
    real = asyncssh.connect
    calls = []

    async def connect(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise asyncssh.ConnectionLost("injected")
        return await real(*args, **kwargs)

    monkeypatch.setattr(asyncssh, "connect", connect)
    return calls


@pytest.mark.parametrize("pin", ["rsa", "ed25519"])
def test_passing_drop_is_not_a_changed_key(rec, payload, monkeypatch, pin):
    """A drop during connect on a server whose keys did not change: yellow, whatever type is
    pinned (the follow-up scan asks for the pinned type first)."""
    _lose_first_connect(monkeypatch)
    o = sshpush.push(rec.target(rec.host_rsa if pin == "rsa" else rec.host_ed), rec.client_key(), payload)
    assert (o.color, o.kind) == ("yellow", "unreachable")


def test_connect_budget_covers_all_addresses(monkeypatch, payload):
    """Four silent addresses: the loop ends after CONNECT_BUDGET, not 4 × CONNECT_TIMEOUT."""
    monkeypatch.setattr(sshpush, "CONNECT_BUDGET", 1.0)
    first = socket.socket()
    first.bind(("127.0.0.1", 0))
    first.listen(1)
    port = first.getsockname()[1]
    silent = [first]
    for i in range(2, 5):                           # the same port on 127.0.0.2-4: accepted, never answered
        s = socket.socket()
        s.bind((f"127.0.0.{i}", port))
        s.listen(1)
        silent.append(s)
    try:
        ports = [port]

        fake = only_for("ck.example.org", lambda port: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"127.0.0.{i + 1}", port)) for i in range(4)])
        monkeypatch.setattr(sshpush.socket, "getaddrinfo", fake)
        key = asyncssh.generate_private_key("ssh-ed25519")
        line = key.export_public_key().decode().split()
        t = sshpush.Target("x", "ck.example.org", ports[0], "root", f"{line[0]} {line[1]}")
        start = time.monotonic()
        o = sshpush.push(t, sshpush.ClientKey(key, "", ""), payload)
        took = time.monotonic() - start
        assert o.kind == "unreachable" and 0.9 <= took < 2.5          # it waited on the silent addresses
        assert select.select([first], [], [], 0)[0]                    # and connected to the first one
        start = time.monotonic()
        assert sshpush.scan_host_key("ck.example.org", ports[0]) is None
        assert time.monotonic() - start < 2.5
    finally:
        for s in silent:
            s.close()


def test_scan_refuses_non_ascii_hosts(rec):
    """Full-width digits pass ipaddress and would reach 127.0.0.1; push refuses them too."""
    assert sshpush.scan_host_key("\uff11\uff12\uff17.0.0.1", rec.port) is None


@pytest.mark.parametrize("pin", ["rsa", "ed25519"])
def test_drop_in_connect_and_first_scan_is_not_a_changed_key(rec, payload, monkeypatch, pin):
    """Connect lost and the first follow-up scan lost too, then the server answers: its keys
    did not change, so yellow."""
    _lose_first_connect(monkeypatch)
    real = asyncssh.get_server_host_key
    scans = []

    async def scan(*args, **kwargs):
        scans.append(kwargs.get("server_host_key_algs"))
        if len(scans) == 1:
            raise asyncssh.ConnectionLost("injected")
        return await real(*args, **kwargs)

    monkeypatch.setattr(asyncssh, "get_server_host_key", scan)
    o = sshpush.push(rec.target(rec.host_rsa if pin == "rsa" else rec.host_ed), rec.client_key(), payload)
    assert (o.color, o.kind) == ("yellow", "unreachable")
    assert len(scans) == 3                       # pinned type (lost), any type, pinned type again

