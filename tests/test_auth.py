# SPDX-License-Identifier: GPL-3.0-or-later
import logging
import os

import pytest

from proxykeep.db import migrate
from proxykeep.web import auth


def test_hash_and_verify():
    h = auth.hash_password("correct horse battery")
    assert h.startswith("scrypt:32768:8:1:") and "$" not in h        # no "$" for Compose
    assert auth.verify_password("correct horse battery", h)
    assert not auth.verify_password("correct horse batterY", h)
    assert auth.hash_password("correct horse battery") != h        # random salt


SALT, DIGEST = "A" * 22, "A" * 43


@pytest.mark.parametrize("bad", ["", "bcrypt:x", f"scrypt:1024:8:1:{SALT}:{DIGEST}",
                                 f"scrypt:4194304:8:1:{SALT}:{DIGEST}",       # n too large
                                 f"scrypt:131072:8:1:{SALT}:{DIGEST}",        # needs more than MAXMEM
                                 f"scrypt:65536:16:1:{SALT}:{DIGEST}",        # likewise
                                 f"scrypt:65536:1:1:{SALT}:{DIGEST}",         # OpenSSL refuses r=1 here
                                 "scrypt:32768:8:1:!!:!!", f"scrypt:30000:8:1:{SALT}:{DIGEST}",
                                 f"scrypt$32768$8$1${SALT}${DIGEST}",         # old separator
                                 "scrypt:32768:8:1-1-9_z"])                   # what Compose made of a "$" hash
def test_bad_hashes(bad):
    with pytest.raises(auth.AuthError):
        auth.parse_hash(bad)
    assert not auth.verify_password("whatever-password", bad)


def test_password_rules():
    with pytest.raises(auth.AuthError):
        auth.hash_password("short")
    assert not auth.verify_password("x" * 2000, auth.hash_password("y" * 12))


SIGNER = auth.SessionSigner(b"k" * 32, idle_seconds=3600, max_seconds=86400)


def test_session_round_trip_and_tamper():
    s = auth.Session("admin", 3, 1000, 1000)
    cookie = SIGNER.dump(s)
    assert SIGNER.load(cookie, now=1100) == s
    payload, sig = cookie.split(".")
    assert SIGNER.load(payload + "." + sig[:-1] + ("A" if sig[-1] != "A" else "B"), now=1100) is None
    other = auth.SessionSigner(b"o" * 32, 3600, 86400)
    assert other.load(cookie, now=1100) is None
    assert SIGNER.load("not-a-cookie", now=1100) is None
    assert SIGNER.load("ä.ö", now=1100) is None


def test_session_idle_and_max():
    s = auth.Session("admin", 1, 1000, 1000)
    assert SIGNER.load(SIGNER.dump(s), now=1000 + 3601) is None              # idle
    late = auth.Session("admin", 1, 1000, 1000 + 86000)
    assert SIGNER.load(SIGNER.dump(late), now=1000 + 86401) is None         # max age


def test_csrf_bound_to_form_and_session():
    c = auth.CsrfTokens(b"c" * 32)
    tok = c.make("s:admin:1:1000", "/check")
    assert c.check("s:admin:1:1000", "/check", tok)
    assert not c.check("s:admin:1:1000", "/logout", tok)
    assert not c.check("s:admin:1:1001", "/check", tok)
    assert not c.check("s:admin:1:1000", "/check", "")
    assert not c.check("s:admin:1:1000", "/check", "äöü")


def test_throttle_grows_and_forgets():
    now = [0.0]
    t = auth.Throttle(clock=lambda: now[0])
    for _ in range(3):
        assert t.attempt("ip:a") == 0
    assert t.attempt("ip:a") == pytest.approx(5)          # refused, nothing booked
    t.failed("ip:a")
    assert t.wait("ip:a") == pytest.approx(10)
    assert t.wait("ip:b") == 0
    now[0] = 4000
    assert t.wait("ip:a") == 0
    t.failed("ip:c")
    t.succeeded("ip:c")
    assert t.wait("ip:c") == 0


def test_throttle_user_key_is_milder():
    now = [0.0]
    t = auth.Throttle(clock=lambda: now[0])
    for i in range(10):                                      # ten addresses, one name
        assert t.attempt(f"ip:{i}", "user:admin") == 0
    assert t.attempt("ip:99", "user:admin") == pytest.approx(5)
    for _ in range(10):
        t.failed("user:admin")
    assert t.wait("user:admin") == pytest.approx(60)       # capped at a minute, never locked out for long


def test_throttle_counts_parallel_attempts():
    import threading
    t = auth.Throttle()
    barrier = threading.Barrier(30)
    results = []

    def go():
        barrier.wait()
        results.append(t.attempt("ip:x", "user:admin"))

    threads = [threading.Thread(target=go) for _ in range(30)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert sum(1 for r in results if r == 0) == 3


def test_failure_line_is_fixed_and_sanitised(caplog):
    caplog.set_level(logging.WARNING, logger="proxykeep.auth")
    auth.log_failure("192.0.2.7", 'evil"\nname')
    assert caplog.records[-1].getMessage() == 'proxykeep: login failed from=192.0.2.7 user="evil??name"'


def test_setup_code():
    code = auth.new_setup_code()
    assert len(code) == 14 and code.count("-") == 2
    assert auth.check_setup_code(f"  {code.upper()} ", code)
    assert not auth.check_setup_code("", code)
    assert not auth.check_setup_code("äöü", code)
    assert not auth.check_setup_code(code, None)


def test_app_secret_file(tmp_path):
    a = auth.load_app_secret(None, str(tmp_path))
    assert len(a) >= 32 and oct(os.stat(tmp_path / "app_secret").st_mode & 0o777) == "0o600"
    assert auth.load_app_secret(None, str(tmp_path)) == a
    assert auth.load_app_secret("z" * 40, str(tmp_path)) == b"z" * 40
    (tmp_path / "app_secret").write_text("short\n")
    b = auth.load_app_secret(None, str(tmp_path))
    assert len(b) >= 32 and b != b"short"
    assert [p.name for p in tmp_path.iterdir()] == ["app_secret"]


def test_env_admin_sync(engine):
    migrate.migrate(engine)
    h1, h2 = auth.hash_password("first-password-1"), auth.hash_password("second-password")
    assert auth.sync_env_admin(engine, "admin", None) == ""
    assert auth.sync_env_admin(engine, "admin", h1) == "created"
    assert auth.sync_env_admin(engine, "admin", h1) == "unchanged"
    assert auth.sync_env_admin(engine, "admin", h2) == "updated"
    with engine.connect() as conn:
        acc = auth.get_account(conn, "admin")
    assert acc.generation == 2 and acc.password_hash == h2
    with pytest.raises(auth.AuthError):
        auth.sync_env_admin(engine, "admin", "plain-text-password")
