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
