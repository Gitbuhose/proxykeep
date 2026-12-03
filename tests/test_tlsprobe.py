# SPDX-License-Identifier: GPL-3.0-or-later
"""The TLS probe against a real local TLS server that picks its certificate by SNI, like
nginx in NPM does."""

import socket
import ssl
import threading

import pytest
from cryptography.hazmat.primitives import serialization

from proxykeep import certs, tlsprobe

from certgen import _leaf_key, leaf, pem


def _ctx(tmp_path, name, cert):
    c, k = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    c.write_text(pem(cert))
    k.write_bytes(_leaf_key("rsa").private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(c), str(k))
    return ctx


@pytest.fixture
def server(tmp_path):
    a, b = leaf(("a.example.org",)), leaf(("b.example.org",))
    ctx_a, ctx_b = _ctx(tmp_path, "a", a), _ctx(tmp_path, "b", b)

    def pick(sock, name, _ctx):
        sock.context = ctx_b if name == "b.example.org" else ctx_a
    ctx_a.sni_callback = pick
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            try:
                with ctx_a.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield port, certs.info(a).sha256, certs.info(b).sha256
    stop.set()
    t.join()
    listener.close()


def test_serves_by_name(server):
    port, sha_a, sha_b = server
    assert tlsprobe.served_sha256("127.0.0.1", port, "a.example.org") == sha_a
    assert tlsprobe.served_sha256("127.0.0.1", port, "b.example.org") == sha_b


def test_unreachable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                     # nothing listens there now
    with pytest.raises(tlsprobe.ProbeError) as exc:
        tlsprobe.served_sha256("127.0.0.1", port, "a.example.org", timeout=1)
    assert exc.value.kind == "unreachable"


def test_not_tls():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def answer():
        conn, _ = listener.accept()
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        conn.close()
    t = threading.Thread(target=answer, daemon=True)
    t.start()
    with pytest.raises(tlsprobe.ProbeError) as exc:
        tlsprobe.served_sha256("127.0.0.1", port, "a.example.org", timeout=2)
    assert exc.value.kind in ("tls", "unreachable")
    t.join()
    listener.close()


def test_silent_server_times_out():
    listener = socket.create_server(("127.0.0.1", 0))         # accepts (backlog) but never speaks TLS
    port = listener.getsockname()[1]
    with pytest.raises(tlsprobe.ProbeError) as exc:
        tlsprobe.served_sha256("127.0.0.1", port, "a.example.org", timeout=0.5)
    assert exc.value.kind == "timeout"
    listener.close()


@pytest.mark.parametrize("name", ["a..example.org", "x" * 64 + ".example.org"])
def test_name_that_cannot_be_sent(server, name):
    port = server[0]
    with pytest.raises(tlsprobe.ProbeError) as exc:
        tlsprobe.served_sha256("127.0.0.1", port, name)
    assert exc.value.kind == "name"
