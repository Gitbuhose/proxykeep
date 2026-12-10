# SPDX-License-Identifier: GPL-3.0-or-later
"""Pushes against a real OpenSSH sshd with a forced command – the way a target is set up.
Skipped where no sshd is installed. Covers what an asyncssh test server does differently
(the order of exit status and end of output) and the `false` command for a key without a
forced command."""

from __future__ import annotations

import getpass
import os
import shutil
import socket
import subprocess
import time

import pytest
from sshhelp import OK_LINE, asyncssh

from proxykeep import sshpush
from proxykeep.secret import Secret

from certgen import chain_pem, key_pem, leaf, pem

SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
pytestmark = pytest.mark.skipif(SSHD is None, reason="no OpenSSH sshd installed")


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def sshd(tmp_path, monkeypatch):
    for name in ("SSH_AUTH_SOCK", "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    if os.geteuid() == 0:
        os.makedirs("/run/sshd", exist_ok=True)
    host = asyncssh.generate_private_key("ssh-ed25519")
    (tmp_path / "host_key").write_bytes(host.export_private_key())
    os.chmod(tmp_path / "host_key", 0o600)
    forced, plain = asyncssh.generate_private_key("ssh-ed25519"), asyncssh.generate_private_key("ssh-ed25519")
    out = tmp_path / "received.pem"
    receiver = tmp_path / "receiver.sh"
    receiver.write_text(f"#!/bin/sh\ncat > '{out}'\nprintf '%s\\n' '{OK_LINE.decode().strip()}'\n")
    os.chmod(receiver, 0o755)
    (tmp_path / "authorized_keys").write_text(
        f'from="127.0.0.1",restrict,command="{receiver}" {forced.export_public_key().decode().strip()}\n'
        f"{plain.export_public_key().decode().strip()}\n")
    port = _free_port()
    (tmp_path / "sshd_config").write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {tmp_path}/host_key\nPidFile {tmp_path}/sshd.pid\n"
        f"AuthorizedKeysFile {tmp_path}/authorized_keys\nStrictModes no\nUsePAM no\n"
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n")
    proc = subprocess.Popen([SSHD, "-D", "-e", "-f", str(tmp_path / "sshd_config")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            if proc.poll() is not None:
                pytest.skip(f"sshd does not start here: {proc.stderr.read().decode()[:200]}")
            time.sleep(0.1)
    line = host.export_public_key().decode().split()
    yield {"port": port, "host_key": f"{line[0]} {line[1]}", "forced": forced, "plain": plain, "out": out}
    proc.terminate()
    proc.wait(5)


@pytest.fixture(scope="module")
def payload() -> Secret:
    return sshpush.bundle(pem(leaf()), chain_pem(), Secret(key_pem("ec")))


def _target(sshd) -> sshpush.Target:
    return sshpush.Target("sshd", "127.0.0.1", sshd["port"], getpass.getuser(), sshd["host_key"])


def test_forced_command_gets_the_bundle(sshd, payload):
    o = sshpush.push(_target(sshd), sshpush.ClientKey(sshd["forced"], "", ""), payload)
    assert (o.color, o.kind, o.exit_status) == ("green", "ok", 0)
    assert sshd["out"].read_text() == payload.reveal()


def test_without_forced_command_false_runs(sshd, payload):
    """`false` instead of a shell: exit 1, no line, red – and no receiver ran."""
    o = sshpush.push(_target(sshd), sshpush.ClientKey(sshd["plain"], "", ""), payload)
    assert (o.color, o.kind, o.exit_status) == ("red", "unparsed", 1)
    assert not sshd["out"].exists()


def test_scan_reads_the_host_key(sshd):
    assert sshpush.scan_host_key("127.0.0.1", sshd["port"]).host_key == sshd["host_key"]
