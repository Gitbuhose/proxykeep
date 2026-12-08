# SPDX-License-Identifier: GPL-3.0-or-later
"""Answers from NPM/AdGuard: size limit and deeply nested JSON (security review, finding 7)."""

import httpx
import pytest

from proxykeep import providers
from proxykeep.providers import PROTOCOL, ProviderError, make_client, request_json
from proxykeep.providers.npm import NpmClient


def _client(handler):
    return make_client("http://npm.example.org", verify=True, timeout=5, transport=httpx.MockTransport(handler))


def test_normal_answer_passes_with_headers():
    c = _client(lambda r: httpx.Response(200, json={"a": [1, 2]}, headers={"x-test": "1"}))
    data, ms = request_json(c, "npm", "GET", "/api/x")
    assert data == {"a": [1, 2]} and ms >= 0


def test_deeply_nested_json_is_a_protocol_error():
    """Whether json raises RecursionError depends on the stack (it did locally on 3.13 and 3.15,
    not on the CI runner's 3.15, measured): either way the client reports a protocol error."""
    nested = b"[" * 100_000 + b"]" * 100_000

    def handler(request):
        if request.url.path == "/api/tokens":
            return httpx.Response(200, json={"token": "t", "expires": "2099-01-01T00:00:00Z"})
        return httpx.Response(200, content=nested)

    with NpmClient("http://npm.example.org", "pk@example.org", "pw", transport=httpx.MockTransport(handler)) as npm:
        with pytest.raises(ProviderError) as e:
            npm.proxy_hosts()
    assert e.value.kind == PROTOCOL


def test_request_json_maps_recursion_error(monkeypatch):
    """Where json does raise RecursionError, request_json turns it into a protocol error."""
    def boom(self, **kw):
        raise RecursionError("too deep")

    monkeypatch.setattr(httpx.Response, "json", boom)
    c = _client(lambda r: httpx.Response(200, content=b"[]"))
    with pytest.raises(ProviderError) as e:
        request_json(c, "npm", "GET", "/api/x")
    assert e.value.kind == PROTOCOL


def test_too_large_answer_is_refused(monkeypatch):
    monkeypatch.setattr(providers, "MAX_ANSWER", 1000)
    big = b'{"a": "' + b"x" * 2000 + b'"}'
    c = _client(lambda r: httpx.Response(200, content=big))
    with pytest.raises(ProviderError) as e:
        request_json(c, "npm", "GET", "/api/x")
    assert e.value.kind == PROTOCOL and e.value.status == 200


def test_too_large_answer_without_content_length(monkeypatch):
    """A streamed answer without Content-Length is cut while reading."""
    monkeypatch.setattr(providers, "MAX_ANSWER", 1000)

    def chunks():                                          # valid JSON, only too large
        yield b'{"a": "'
        for _ in range(10):
            yield b"x" * 300
        yield b'"}'

    c = _client(lambda r: httpx.Response(200, content=chunks()))
    with pytest.raises(ProviderError) as e:
        request_json(c, "npm", "GET", "/api/x")
    assert e.value.kind == PROTOCOL


def test_announced_size_is_refused_before_reading(monkeypatch):
    monkeypatch.setattr(providers, "MAX_ANSWER", 1000)
    read = []

    def body():
        read.append(1)
        yield b"{}"

    c = _client(lambda r: httpx.Response(200, headers={"content-length": "5000"}, content=body()))
    with pytest.raises(ProviderError):
        request_json(c, "npm", "GET", "/api/x")
    assert read == []


def test_identity_is_asked_and_packed_answers_are_refused():
    import gzip
    seen = []

    def handler(request):
        seen.append(request.headers.get("accept-encoding"))
        return httpx.Response(200, content=gzip.compress(b'{"a": 1}'), headers={"content-encoding": "gzip"})

    with pytest.raises(ProviderError) as e:
        request_json(_client(handler), "npm", "GET", "/api/x")
    assert e.value.kind == PROTOCOL and seen == ["identity"]


def test_bad_content_length_in_an_answer():
    c = _client(lambda r: httpx.Response(200, content=b"{}", headers={"content-length": "abc"}))
    with pytest.raises(ProviderError) as e:
        request_json(c, "npm", "GET", "/api/x")
    assert e.value.kind == PROTOCOL


def test_too_many_json_values_are_refused_before_parsing(monkeypatch):
    """Parsing makes an object of every value; 16 MiB of "[{},{},…]" took 1.8 GB (measured)."""
    parsed = []
    monkeypatch.setattr(httpx.Response, "json", lambda self, **kw: parsed.append(1))
    many = b"[" + b",".join([b"{}"] * (providers.MAX_JSON_VALUES + 1)) + b"]"
    with pytest.raises(ProviderError) as e:
        request_json(_client(lambda r: httpx.Response(200, content=many)), "npm", "GET", "/api/x")
    assert e.value.kind == PROTOCOL and parsed == []
    fine = b"[" + b",".join([b"1"] * 1000) + b"]"
    request_json(_client(lambda r: httpx.Response(200, content=fine)), "npm", "GET", "/api/x")
    assert parsed == [1]


def test_too_many_list_items_from_npm(monkeypatch):
    from proxykeep.providers import npm as npm_provider
    monkeypatch.setattr(npm_provider, "MAX_ITEMS", 3)

    def handler(request):
        if request.url.path == "/api/tokens":
            return httpx.Response(200, json={"token": "t", "expires": "2099-01-01T00:00:00Z"})
        return httpx.Response(200, json=[{}] * 4)

    with NpmClient("http://npm.example.org", "pk@example.org", "pw", transport=httpx.MockTransport(handler)) as npm:
        with pytest.raises(ProviderError) as e:
            npm.certificates()
    assert e.value.kind == PROTOCOL


class _Drip:
    """A real server that sends its answer one byte at a time (head or body)."""

    def __init__(self, head_slow: bool, pause: float = 0.1, tls=None, length: bool = True):
        import socket
        import threading
        self.tls, self.length = tls, length
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.head_slow, self.pause = head_slow, pause
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        import time
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                if self.tls is not None:
                    conn = self.tls.wrap_socket(conn, server_side=True)
                conn.recv(65536)
                body = b"[" + b"1," * 30 + b"1]"
                head = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                head += (b"content-length: %d\r\n\r\n" % len(body)) if self.length else b"\r\n"   # else: until close
                slow, fast = (head, body) if self.head_slow else (body, head)
                if not self.head_slow:
                    conn.sendall(fast)
                for i in range(len(slow)):
                    conn.sendall(slow[i:i + 1])
                    time.sleep(self.pause)
                if self.head_slow:
                    conn.sendall(fast)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.sock.close()


def _tls_context(tmp_path):
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "npm.example.org")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    return ctx


@pytest.mark.parametrize("head_slow,tls,length", [(False, False, True), (True, False, True), (True, True, True),
                                                (False, False, False)],
                         ids=["body", "head", "tls-head", "body-until-close"])
def test_whole_answer_has_a_deadline(head_slow, tls, length, tmp_path):
    """httpx's read timeout counts per read: one byte every 0.1 s never trips 0.5 s. The whole
    call has 2 × 0.5 s; the drip would take over 6 s. Over TLS the watchdog must reach the
    socket that the TLS layer took over."""
    import time
    srv = _Drip(head_slow, tls=_tls_context(tmp_path) if tls else None, length=length)
    try:
        scheme = "https" if tls else "http"
        c = make_client(f"{scheme}://127.0.0.1:{srv.port}", verify=False, timeout=0.5, transport=None)
        start = time.monotonic()
        with pytest.raises(ProviderError) as e:
            request_json(c, "npm", "GET", "/api/x")
        took = time.monotonic() - start
    finally:
        srv.close()
    assert e.value.kind == "timeout"
    assert 0.9 < took < 2.0


def test_call_deadline_fits_the_lock_and_the_upload_log():
    from proxykeep import certactions, runs
    from proxykeep.providers import READ_TIMEOUT, WRITE_TIMEOUT, call_deadline
    assert call_deadline(READ_TIMEOUT.read) == 8 and call_deadline(WRITE_TIMEOUT.read) == 40
    assert 2 * call_deadline(WRITE_TIMEOUT.read) < runs.LOCK_STALE.total_seconds()          # two calls per heartbeat
    assert 7 * call_deadline(WRITE_TIMEOUT.read) < certactions.STALE.total_seconds()        # an upload's calls


def test_deadline_without_a_socket():
    """A transport without a socket (the watchdog cannot shut anything down): the clock check
    in the body loop ends the call."""
    import time

    class Slow(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(40):
                time.sleep(0.05)
                yield b" "

    c = make_client("http://npm.example.org", verify=False, timeout=0.5,
                    transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=Slow())))
    start = time.monotonic()
    with pytest.raises(ProviderError) as e:
        request_json(c, "npm", "GET", "/api/x")
    assert e.value.kind == "timeout" and time.monotonic() - start < 1.8
