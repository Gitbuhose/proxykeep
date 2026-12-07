# SPDX-License-Identifier: GPL-3.0-or-later
"""NPM and AdGuard clients against stand-ins: checks, error kinds, nothing leaks."""

import logging

import httpx
import pytest

from proxykeep.providers import ProviderError, npm
from proxykeep.providers.dns import Rewrite, adguard, resolve_chain

from fakes.adguard import FakeAdGuard
from fakes.npm import SECRET_IN_BODY, TOKEN, FakeNpm

NPM_URL = "http://npm.example.org:81"
AG_URL = "http://dns.example.org"


def states(checks):
    return [(c.name, c.state) for c in checks]


def test_npm_all_fine():
    fake = FakeNpm()
    checks = npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport())
    assert states(checks) == [("reachable", "ok"), ("login", "ok"), ("user", "ok"), ("permissions", "ok")]
    assert checks[0].params["version"] == "2.17.1"
    assert "GET /api/users/me" in fake.calls


def test_npm_admin_user_is_a_warning():
    fake = FakeNpm(roles=["admin"])
    assert states(npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport()))[2:] == \
        [("user", "warn"), ("permissions", "ok")]


def test_npm_missing_permissions():
    fake = FakeNpm(permissions={"visibility": "user", "proxy_hosts": "manage", "certificates": "view"})
    checks = npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport())
    assert checks[-1].state == "warn"
    assert checks[-1].params["missing"] == "visibility=user, certificates=view"


def test_npm_without_permissions_field():
    fake = FakeNpm(permissions=None)
    assert npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport())[-1].state == "unknown"


def test_npm_wrong_password(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeNpm()
    checks = npm.check(NPM_URL, fake.user, "wrong", transport=fake.transport())
    assert states(checks) == [("reachable", "ok"), ("login", "fail")]
    assert checks[1].detail == "err.auth" and checks[1].params["status"] == 400   # NPM 2.17.1: 400, not 401
    assert SECRET_IN_BODY not in caplog.text


def test_npm_refused_sign_in_is_auth_for_every_reason():
    """NPM 2.17.1 answers 400 for a wrong password, an unknown e-mail, a disabled account
    and an account without a password; all of them are "sign-in refused", not "unexpected"."""
    fake = FakeNpm()
    for user, password in ((fake.user, "wrong"), ("nobody@example.org", fake.password)):
        with pytest.raises(ProviderError) as info:
            npm.NpmClient(NPM_URL, user, password, transport=fake.transport()).login()
        assert (info.value.kind, info.value.status) == ("auth", 400)
    fake.disabled = True
    checks = npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport())
    assert states(checks) == [("reachable", "ok"), ("login", "fail")] and checks[1].detail == "err.auth"


def test_npm_other_errors_of_the_sign_in_keep_their_kind():
    client = npm.NpmClient(NPM_URL, "proxykeep@example.org", "pw", transport=httpx.MockTransport(
        lambda r: httpx.Response(500, json={"error": {"message": SECRET_IN_BODY}})))
    with pytest.raises(ProviderError) as info:
        client.login()
    assert (info.value.kind, info.value.status) == ("http", 500)


def test_npm_too_many_sign_ins(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeNpm()
    fake.login_limit = 2
    for _ in range(2):
        npm.check(NPM_URL, fake.user, "wrong", transport=fake.transport())
    checks = npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport())
    assert checks[1].detail == "err.rate_limited" and checks[1].params["status"] == 429
    assert SECRET_IN_BODY not in caplog.text


def test_npm_two_factor():
    fake = FakeNpm(requires_2fa=True)
    assert npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport())[1].detail == "err.two_factor"


def test_errors_never_carry_the_body():
    fake = FakeNpm()
    client = npm.NpmClient(NPM_URL, fake.user, "wrong", transport=fake.transport())
    with pytest.raises(ProviderError) as info:
        client.login()
    assert SECRET_IN_BODY not in str(info.value) and info.value.__cause__ is None
    assert info.value.__suppress_context__ or info.value.__context__ is None


def test_token_never_logged(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeNpm()
    npm.check(NPM_URL, fake.user, fake.password, transport=fake.transport())
    assert TOKEN not in caplog.text and fake.password not in caplog.text


@pytest.mark.parametrize("exc,kind", [
    (httpx.ConnectError("refused"), "unreachable"),
    (httpx.ConnectTimeout("slow"), "timeout"),
    (httpx.ReadTimeout("slow"), "timeout"),
])
def test_network_errors(exc, kind):
    def boom(request):
        raise exc
    checks = npm.check(NPM_URL, "u", "p", transport=httpx.MockTransport(boom))
    assert checks == [checks[0]] and checks[0].detail == f"err.{kind}"


@pytest.mark.parametrize("response,kind", [
    (httpx.Response(200, text="<html>not json</html>"), "protocol"),
    (httpx.Response(200, json={"status": "OK"}), "protocol"),
    (httpx.Response(302, headers={"location": "https://npm.example.org/"}), "redirect"),
    (httpx.Response(500, text="boom"), "http"),
    (httpx.Response(404, text="nope"), "not_found"),
])
def test_odd_answers(response, kind):
    checks = npm.check(NPM_URL, "u", "p", transport=httpx.MockTransport(lambda r: response))
    assert checks[0].detail == f"err.{kind}"


def test_client_ignores_proxy_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.org:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example.org:3128")
    client = npm.NpmClient(NPM_URL, "u", "p")
    assert client._http._trust_env is False
    client.close()


def test_adguard_all_fine():
    fake = FakeAdGuard()
    checks = adguard.check(AG_URL, fake.user, fake.password, "npm.example.org", transport=fake.transport())
    assert states(checks) == [("reachable", "ok"), ("rewrites", "ok"), ("target", "ok")]
    assert checks[1].params["count"] == 3


def test_adguard_variants():
    fake = FakeAdGuard(running=False, switch=None)
    checks = adguard.check(AG_URL, fake.user, fake.password, "missing.example.org", transport=fake.transport())
    assert states(checks) == [("reachable", "warn"), ("rewrites", "unknown"), ("target", "warn")]
    fake = FakeAdGuard(switch=False)
    assert adguard.check(AG_URL, fake.user, fake.password, None, transport=fake.transport())[1].state == "warn"


def test_adguard_wrong_password():
    fake = FakeAdGuard()
    checks = adguard.check(AG_URL, fake.user, "nope", None, transport=fake.transport())
    assert states(checks) == [("reachable", "fail")] and checks[0].detail == "err.auth"


def test_adguard_list_and_no_writes_yet():
    fake = FakeAdGuard(rewrites=[{"domain": "A.example.org.", "answer": " 192.0.2.1 "}])
    with adguard.AdGuard(AG_URL, fake.user, fake.password, transport=fake.transport()) as ag:
        assert ag.list() == [Rewrite("a.example.org", "192.0.2.1", True)]
        with pytest.raises(NotImplementedError):
            ag.add(Rewrite("b.example.org", "192.0.2.2"))


def test_resolve_chain():
    rw = [Rewrite("a.example.org", "npm.example.org"), Rewrite("npm.example.org", "192.0.2.10"),
          Rewrite("loop1.example.org", "loop2.example.org"), Rewrite("loop2.example.org", "loop1.example.org"),
          Rewrite("off.example.org", "192.0.2.2", enabled=False), Rewrite("*.example.org", "192.0.2.3"),
          Rewrite("v6.example.org", "2001:db8::1")]
    assert resolve_chain("A.example.org", rw) == ["a.example.org", "npm.example.org", "192.0.2.10"]
    assert resolve_chain("loop1.example.org", rw) is None
    # like AdGuard: a disabled exact entry does not count, the wildcard answers instead
    assert resolve_chain("off.example.org", rw) == ["off.example.org", "192.0.2.3"]
    assert resolve_chain("x.example.org", rw) == ["x.example.org", "192.0.2.3"]
    assert resolve_chain("example.org", rw) is None              # a wildcard never covers the domain itself
    assert resolve_chain("v6.example.org", rw) == ["v6.example.org", "2001:db8::1"]
