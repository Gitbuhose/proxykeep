# SPDX-License-Identifier: GPL-3.0-or-later
"""Request bodies: URL-encoded and small, checked before any route (security review, finding 2)."""

import pytest

from proxykeep.web import app as webapp

from webhelp import ORIGIN, make_client, setup_account

FORM = {"Content-Type": "application/x-www-form-urlencoded"}


@pytest.fixture
def client(settings_factory):
    return make_client(settings_factory(DNS_PROVIDER="none"))


@pytest.mark.parametrize("path", ["/login", "/setup", "/logout", "/switch", "/connection"])
def test_multipart_is_refused_before_anything_else(client, path, monkeypatch):
    from starlette import formparsers
    spooled = []
    real = formparsers.SpooledTemporaryFile

    def watch(*a, **kw):
        spooled.append(1)
        return real(*a, **kw)

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", watch)   # starlette imported the name itself
    r = client.post(path, files={"f": ("big.bin", b"x" * (2 * 1024 * 1024))})
    assert r.status_code == 415 and r.text == "Unsupported Media Type"
    assert spooled == []                                    # Starlette's multipart parser never ran
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"


def test_large_form_is_refused(client):
    r = client.post("/login", content="user=" + "a" * (webapp.FORM_MAX_BODY + 1), headers=FORM)
    assert r.status_code == 413
    chunks = (b"a" * 1024 for _ in range(70))              # no Content-Length: counted while read
    assert client.post("/login", content=chunks, headers=FORM).status_code == 413


def test_bad_content_length(client):
    r = client.post("/login", content="user=a", headers={**FORM, "Content-Length": "abc"})
    assert r.status_code == 400


def test_small_forms_and_empty_posts_still_work(client):
    setup_account(client)
    r = client.post("/logout", headers={"Origin": ORIGIN})      # no body, no content type
    assert r.status_code != 415 and r.status_code < 500
    assert client.get("/healthz").status_code == 200


def test_upload_path_has_its_own_larger_limit(client):
    """Between UPLOAD_MAX_BODY and twice that, the upload route answers with its own
    translated message; above, the outer limit answers."""
    setup_account(client)
    body = "chain=" + "A" * (webapp.UPLOAD_MAX_BODY + 10)
    r = client.post("/certificates/upload", content=body, headers=FORM)
    assert r.status_code == 413 and r.text != "Content Too Large"
    body = "chain=" + "A" * (2 * webapp.UPLOAD_MAX_BODY + 10)
    r = client.post("/certificates/upload", content=body, headers=FORM)
    assert r.status_code == 413 and r.text == "Content Too Large"


def test_multipart_variants_and_double_content_type(client):
    chunks = (b"--x\r\n" + b"a" * 1000 for _ in range(10))
    r = client.post("/login", content=chunks, headers={"Content-Type": "MULTIPART/Form-Data; boundary=x"})
    assert r.status_code == 415                                        # chunked, upper case
    r = client.post("/login", content="user=a", headers=[("Content-Type", "multipart/form-data; boundary=x"),
                                                         ("Content-Type", "application/x-www-form-urlencoded")])
    assert r.status_code == 400 and r.text == "Bad Request"          # refused here, before Starlette parses
    r = client.post("/login", content="user=a",
                    headers={"Content-Type": "Application/X-WWW-Form-URLencoded; charset=UTF-8"})
    assert r.status_code != 415                                        # a body, so the type is checked
