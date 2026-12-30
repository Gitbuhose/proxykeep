# SPDX-License-Identifier: GPL-3.0-or-later
"""TXT records for an ACME order at the public DNS provider (stage 4b)."""

import copy
import logging
import os

import httpx
import pytest

from proxykeep import cli, config
from proxykeep.providers import READ_TIMEOUT, ProviderError, txt
from proxykeep.providers.txt import TxtError, Zone, ionos
from proxykeep.providers.txt.ionos import Ionos

from fakes.ionos import KEY, FakeIonos, error

NAME = "_acme-challenge.example.org"
ONE, TWO = "A" * 43, "b-_9" * 10 + "xyz"


def client(fake: FakeIonos, key: str = KEY) -> Ionos:
    return Ionos(key, transport=fake.transport())


def settings(**env):
    return config.load({"ACME_DNS_PROVIDER": "ionos", "IONOS_API_KEY": KEY, **env})


# --- settings -----------------------------------------------------------------------------------

@pytest.mark.parametrize("env", [
    {"ACME_DNS_PROVIDER": "other"}, {"ACME_DNS_PROVIDER": "ionos"},
    *({"ACME_DNS_PROVIDER": "ionos", "IONOS_API_KEY": k} for k in ("noseparator", ".secret", "prefix.", "a. b",
                                                                  "a.b\nX: y", "ä.b"))])
def test_wrong_settings(env):
    with pytest.raises(config.ConfigError) as exc:
        config.load(env)
    assert env.get("IONOS_API_KEY", "-") not in str(exc.value)


def test_settings(tmp_path):
    assert config.load({}).acme_dns_provider == "none" and txt.open_provider(config.load({})) is None
    (tmp_path / "key").write_text(KEY + "\n")
    s = config.load({"ACME_DNS_PROVIDER": "IONOS", "IONOS_API_KEY_FILE": str(tmp_path / "key")})
    assert (s.acme_dns_provider, s.ionos_api_key) == ("ionos", KEY) and "secret-part" not in repr(s)
    with txt.open_provider(s) as provider:
        assert isinstance(provider, Ionos)


# --- zones --------------------------------------------------------------------------------------

def test_longest_zone_wins():
    zones = [Zone("1", "example.org"), Zone("2", "lab.example.org"), Zone("3", "other-example.org")]
    find = lambda name: txt.find_zone(f"_acme-challenge.{name}", zones, "x").id           # noqa: E731
    assert txt.find_zone(NAME, [*zones, Zone("4", NAME)], "x").id == "4"      # delegated: a zone of its own
    assert [find(n) for n in ("example.org", "a.example.org", "lab.example.org", "a.lab.example.org",
                              "xlab.example.org", "other-example.org")] == ["1", "1", "2", "2", "1", "3"]
    twins = [Zone("5", "example.org", writable=False), Zone("6", "example.org")]
    assert [txt.find_zone(NAME, z, "x").id for z in (twins, twins[::-1])] == ["6", "6"]
    with pytest.raises(TxtError) as exc:
        txt.find_zone(NAME, [Zone("6", "example.org"), Zone("7", "example.org")], "x")
    assert (exc.value.kind, exc.value.code) == (txt.NO_ZONE, "SEVERAL_ZONES")
    for name in ("example.net", "another-example.org", "org"):
        with pytest.raises(TxtError) as exc:
            find(name)
        assert exc.value.kind == txt.NO_ZONE


def test_zone_that_cannot_be_written():
    fake = FakeIonos("example.org", "lab.example.org")
    fake.zone("lab.example.org")["type"] = "SLAVE"
    with client(fake) as c:
        c.add(NAME, ONE)
        with pytest.raises(TxtError) as exc:                  # the shorter zone would be no help
            c.add("_acme-challenge.lab.example.org", ONE)
    assert exc.value.kind == txt.NO_ZONE and fake.values("_acme-challenge.lab.example.org") == []


def test_zone_of_its_own_for_the_challenge():
    fake = FakeIonos("example.org", NAME)
    with client(fake) as c:
        c.add(NAME, ONE)
        assert c.count(NAME, ONE) == 1 and fake.zone(NAME)["records"][-1]["content"] == f'"{ONE}"'
        assert c.remove(NAME, ONE) == 1
    assert ONE not in fake.values(NAME)


def test_own_ca_does_not_count_for_the_public_provider(monkeypatch):
    asked = []
    real = txt.verify_context
    monkeypatch.setattr(txt, "verify_context", lambda ca: asked.append(ca) or real(ca))
    txt.open_provider(settings(EXTRA_CA_FILE="/etc/own-ca.pem")).__exit__()
    assert asked == [None]


# --- add and remove -----------------------------------------------------------------------------

def test_two_values_at_one_name_and_nothing_else_touched():
    fake = FakeIonos("example.org", "example.net")
    before = copy.deepcopy(fake.zones)
    with client(fake) as c:
        for value in (ONE, TWO):
            c.add(NAME, value)
        assert sorted(fake.values(NAME)) == sorted([ONE, TWO])
        assert (c.count(NAME, ONE), c.count(NAME, TWO), c.count(NAME, "C" * 43)) == (1, 1, 0)
        c.add(NAME, ONE)                                      # already there
        assert sorted(fake.values(NAME)) == sorted([ONE, TWO])
        assert c.remove(NAME, ONE) == 1 and fake.values(NAME) == [TWO]
        assert c.remove(NAME, ONE) == 0
        assert c.remove(NAME, TWO) == 1
    assert fake.zones == before
    assert fake.calls.count("GET /zones") == 1
    assert {x.split()[0] for x in fake.calls} == {"GET", "POST", "DELETE"}


def test_record_as_sent():
    fake = FakeIonos()
    with client(fake) as c:
        c.add("_acme-challenge.app.example.org", ONE)
    record = fake.zone("example.org")["records"][-1]
    assert (record["name"], record["type"], record["ttl"], record["disabled"]) == (
        "_acme-challenge.app.example.org", "TXT", 60, False)


@pytest.mark.parametrize("filtering", [True, False])
def test_only_the_exact_record_is_deleted(filtering):
    """Also when the provider ignores the filter and hands out the whole zone."""
    fake = FakeIonos(filtering=filtering)
    put = lambda host, kind, content, **kw: fake.put("example.org", host, kind, content, **kw)      # noqa: E731
    put("_acme-challenge", "TXT", f'"{TWO}"')
    put("_acme-challenge", "TXT", f'"{ONE.lower()}"')
    put("_acme-challenge", "TXT", f'"{ONE}x"')
    put("_acme-challenge", "CAA", ONE)
    put("_acme-challenge.app", "TXT", f'"{ONE}"')
    before = copy.deepcopy(fake.zones)
    put("_acme-challenge", "TXT", ONE)                        # without quotes
    put("_acme-challenge", "TXT", f'"{ONE}"', name="_ACME-challenge.Example.org.") if not filtering else None
    put("_acme-challenge", "TXT", f'"{ONE}"', disabled=True)
    with client(fake) as c:
        assert c.count(NAME, ONE) == (1 if filtering else 2)  # a disabled one is not visible
        assert c.remove(NAME, ONE) == (2 if filtering else 3)
    assert fake.zones == before


@pytest.mark.parametrize("name,value", [
    ("example.org", ONE), ("www.example.org", ONE), ("_acme-challenge.", ONE), ("_acme-challenge.org", ONE),
    ("_acme-challenge.*.example.org", ONE), (NAME.upper(), ONE), (NAME + ".", ONE), (NAME + "\n", ONE),
    ("x._acme-challenge.example.org", ONE), ("_acme-challenge.a..example.org", ONE),
    ("_acme-challenge." + "a." * 120 + "example.org", ONE),
    (NAME, ""), (NAME, "v=spf1 -all"), (NAME, ONE + "A"), (NAME, ONE[1:]), (NAME, ONE[1:] + "\n"),
    (NAME, '"' + ONE[2:] + '"')])
def test_only_records_of_a_challenge(name, value):
    fake = FakeIonos()
    with client(fake) as c:
        for call in (c.add, c.remove, c.count):
            with pytest.raises(ValueError, match="ACME challenge"):
                call(name, value)
    assert fake.calls == []


# --- lost and strange answers -------------------------------------------------------------------

def test_lost_answer_to_an_add():
    fake = FakeIonos()
    fake.lose = 1
    with client(fake) as c:
        c.add(NAME, ONE)                                      # it is there, so all is well
        assert fake.values(NAME) == [ONE]
        fake.hook = lambda r: error(500, "INTERNAL_SERVER_ERROR") if r.method == "POST" else None
        with pytest.raises(TxtError) as exc:
            c.add(NAME, TWO)
    assert (exc.value.kind, exc.value.status, exc.value.code) == ("http", 500, "INTERNAL_SERVER_ERROR")


def test_add_reports_the_first_error():
    """The look-up after a failed add fails as well: the error of the add counts."""
    fake = FakeIonos()
    seen = []

    def hook(request):
        seen.append(request.method)
        if request.method == "POST":
            return error(400, "INVALID_RECORD")
        return error(503, "LATER") if "POST" in seen else None
    fake.hook = hook
    with client(fake) as c, pytest.raises(TxtError) as exc:
        c.add(NAME, ONE)
    assert (exc.value.status, exc.value.code) == (400, "INVALID_RECORD")


def test_refused_add_is_not_looked_up():
    fake = FakeIonos()
    fake.hook = lambda r: error(429, "RATE") if r.method == "POST" else None
    with client(fake) as c, pytest.raises(TxtError) as exc:
        c.add(NAME, ONE)
    assert exc.value.kind == "rate_limited" and fake.calls[-1].startswith("POST")


def test_record_added_twice_is_deleted_twice():
    """An add whose answer came too late can leave the record twice."""
    fake = FakeIonos()
    for _ in range(2):
        fake.put("example.org", "_acme-challenge", "TXT", f'"{ONE}"')
    with client(fake) as c:
        assert c.remove(NAME, ONE) == 2
    assert fake.values(NAME) == []


def test_delete_again_after_a_lost_answer():
    fake = FakeIonos()
    with client(fake) as c:
        c.add(NAME, ONE)
        fake.lose = 1
        with pytest.raises(TxtError):
            c.remove(NAME, ONE)
        assert c.remove(NAME, ONE) == 0
        c.add(NAME, ONE)
        record = fake.zone("example.org")["records"].pop()    # gone between look-up and delete
        fake.hook = lambda r: (httpx.Response(200, json={"id": next(iter(fake.zones)), "records": [record]})
                               if r.method == "GET" else None)
        assert c.remove(NAME, ONE) == 1
    assert fake.values(NAME) == []


@pytest.mark.parametrize("answer", [error(404, "ZONE_NOT_FOUND"), httpx.Response(404, text="<html>"),
                                    httpx.Response(404, json=[]), error(500, "RECORD_NOT_FOUND"),
                                    error(401, "RECORD_NOT_FOUND")])
def test_only_record_not_found_means_gone(answer):
    fake = FakeIonos()
    with client(fake) as c:
        c.add(NAME, ONE)
        fake.hook = lambda r: answer if r.method == "DELETE" else None
        with pytest.raises(TxtError) as exc:
            c.remove(NAME, ONE)
    assert exc.value.status == answer.status_code and fake.values(NAME) == [ONE]


def test_one_failed_delete_does_not_stop_the_others():
    fake = FakeIonos()
    first, _second = (fake.put("example.org", "_acme-challenge", "TXT", f'"{ONE}"') for _ in range(2))
    fake.hook = lambda r: error(500, "X") if r.method == "DELETE" and r.url.path.endswith(first["id"]) else None
    with client(fake) as c:
        with pytest.raises(TxtError) as exc:
            c.remove(NAME, ONE)
        assert exc.value.status == 500 and fake.values(NAME) == [ONE]
        fake.hook = None
        assert c.remove(NAME, ONE) == 1


@pytest.mark.parametrize("more", [{}, {"records": None}, {"records": []}])
def test_zone_without_records(more):
    """On purpose: an answer about the right zone may leave an empty list out."""
    fake = FakeIonos()
    fake.hook = lambda r: httpx.Response(200, json={"id": ZONE, **more}) if len(r.url.path.split("/")) == 5 else None
    with client(fake) as c:
        assert c.count(NAME, ONE) == c.remove(NAME, ONE) == 0


ZONE = next(iter(FakeIonos().zones))
GOOD = {"id": "r-1", "name": NAME, "type": "TXT", "content": ONE}


@pytest.mark.parametrize("answer", [
    {"zones": []}, [5], [{"name": "example.org"}], [{"id": "../../x", "name": "example.org"}],
    [{"id": "a/b", "name": "example.org"}], [{"id": "a\n", "name": "example.org"}], [{"id": 7, "name": "example.org"}],
    None, "x"])
def test_strange_zones(answer):
    fake = FakeIonos()
    fake.hook = lambda r: httpx.Response(200, json=answer)
    with client(fake) as c, pytest.raises(TxtError) as exc:
        c.zones()
    assert exc.value.kind == "protocol"


@pytest.mark.parametrize("answer", [
    [], None, {}, {"id": "another", "records": []}, {"id": ZONE, "records": {"a": 1}}, {"id": ZONE, "records": {}},
    {"id": ZONE, "records": 0}, {"id": ZONE, "records": ""}, {"id": ZONE, "records": False},
    {"id": ZONE, "records": [1]},
    {"id": ZONE, "records": [{**GOOD, "id": "r-1/../../zones"}]}, {"id": ZONE, "records": [{**GOOD, "id": None}]},
    {"id": ZONE, "records": [GOOD, {**GOOD, "id": "?"}]}])
def test_strange_records(answer):
    """No answer about the zone is no "nothing there", and nothing is deleted on its word."""
    fake = FakeIonos()
    fake.hook = lambda r: httpx.Response(200, json=answer) if len(r.url.path.split("/")) == 5 else None
    with client(fake) as c, pytest.raises(TxtError) as exc:
        c.remove(NAME, ONE)
    assert exc.value.kind == "protocol" and not any(x.startswith("DELETE") for x in fake.calls)


@pytest.mark.parametrize("body", [b"", b"<html>", b"[]", b"{}", b"[1]", b'[{"code": 5}]', b'[{"code": "with space"}]',
                                  b'[{"code": "X\\n"}]', b'[{"code": "' + b"A" * 61 + b'"}]'])
def test_error_code_is_foreign_text(body):
    fake = FakeIonos()
    fake.hook = lambda r: httpx.Response(400, content=body)
    with client(fake) as c, pytest.raises(TxtError) as exc:
        c.zones()
    assert (exc.value.status, exc.value.code) == (400, None)


def test_key_and_body_stay_out_of_errors_and_log(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeIonos()
    with client(fake, "public-prefix.wrong-secret") as c, pytest.raises(TxtError) as exc:
        c.zones()
    assert (exc.value.kind, exc.value.code) == ("auth", "UNAUTHORIZED")
    for text in (str(exc.value), repr(exc.value), caplog.text):
        assert "wrong-secret" not in text and "nobody" not in text


def test_redirect_does_not_get_the_key():
    fake = FakeIonos()
    fake.hook = lambda r: httpx.Response(302, headers={"Location": "https://other.example.net/"})
    with client(fake) as c, pytest.raises(TxtError) as exc:
        c.zones()
    assert exc.value.kind == "redirect" and len(fake.calls) == 1


# --- connection test and trial ------------------------------------------------------------------

def test_check_lines():
    fake = FakeIonos("example.org", "example.net", "slave.example.net")
    fake.zone("slave.example.net")["type"] = "SLAVE"

    def line(s=None):
        (c,) = txt.check(s or settings(), transport=fake.transport())
        return c.state, c.detail, c.params
    assert line() == ("ok", "detail.txt.zones", {"provider": "IONOS", "count": 2})
    assert line(settings(IONOS_API_KEY="a.b")) == ("fail", "detail.txt.refused", {"provider": "IONOS", "status": 401})
    fake.hook = lambda r: error(500, "X")
    assert line() == ("fail", "err.http", {"status": 500})
    fake.hook = lambda r: httpx.Response(200, json=[])
    assert line()[:2] == ("warn", "detail.txt.no_zones")
    assert line(config.load({}))[:2] == ("warn", "detail.txt.none")
    assert {x.split()[0] for x in fake.calls} == {"GET"}


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    fake = FakeIonos()
    real = Ionos.__init__
    monkeypatch.setattr(Ionos, "__init__",
                        lambda self, *a, **kw: real(self, *a, **{**kw, "transport": fake.transport()}))
    monkeypatch.setattr(cli.logsetup, "setup", lambda: None)
    for name in list(os.environ):
        if name.startswith(("ACME_", "NPM_", "ADGUARD_", "SSH_", "DNS_", "IONOS_")):
            monkeypatch.delenv(name)
    for k, v in {"DATA_DIR": str(tmp_path), "ACME_DNS_PROVIDER": "ionos", "IONOS_API_KEY": KEY}.items():
        monkeypatch.setenv(k, v)

    def call(*args):
        umask = os.umask(0o022)
        try:
            code = cli.main(list(args))
        finally:
            os.umask(umask)
        out = capsys.readouterr()
        return code, out.out, out.err
    call.fake = fake
    return call


def test_command_dns_test(run):
    before = copy.deepcopy(run.fake.zones)
    code, out, err = run("acme-dns-test", "Example.org.")
    assert (code, err) == (0, "") and NAME in out and "all deleted again" in out
    assert out.count("OK ") == 8 and "FAIL" not in out
    assert run.fake.zones == before and sum(x.startswith("POST") for x in run.fake.calls) == 2


def test_command_dns_test_cleans_up_after_errors(run):
    def hook(request):
        return error(400, "INVALID_RECORD") if request.method == "POST" and run.fake.values(NAME) else None
    run.fake.hook = hook
    code, out, err = run("acme-dns-test", "example.org")
    assert code == 1 and "INVALID_RECORD" in out and NAME in err and "all deleted" not in out
    assert run.fake.values(NAME) == [] and any(x.startswith("DELETE") for x in run.fake.calls)


def test_command_dns_test_says_when_a_record_stays(run):
    run.fake.hook = lambda r: error(500, "INTERNAL_SERVER_ERROR") if r.method == "DELETE" else None
    code, out, err = run("acme-dns-test", "example.org")
    assert code == 1 and out.count("FAIL") == 4 and "left at" in err


@pytest.mark.parametrize("method,left", [("POST", 0), ("DELETE", 2)])
def test_command_dns_test_interrupted(run, capsys, method, left):
    """Ctrl-C while adding: cleaned up all the same. While cleaning up: it says where to look."""
    seen = []

    def hook(request):
        if request.method == method:
            seen.append(1)
            if len(seen) == (2 if method == "POST" else 1):
                raise KeyboardInterrupt
    run.fake.hook = hook
    with pytest.raises(KeyboardInterrupt):
        run("acme-dns-test", "example.org")
    assert len(run.fake.values(NAME)) == left and f"left at {NAME}" in capsys.readouterr().err


def test_trial_cleans_up_when_nobody_reads():
    fake, lines = FakeIonos(), []

    def say(line):
        lines.append(line)
        raise BrokenPipeError
    with client(fake) as c:
        assert txt.trial(c, NAME, say)
    assert len(lines) == 8 and fake.values(NAME) == []


def test_check_asks_a_provider_without_a_ca(run, monkeypatch):
    monkeypatch.setenv("DNS_PROVIDER", "none")
    code, out, _err = run("check")
    assert code == 0 and "acme: not configured" in out and "OK       acme dns          IONOS answers, zones: 1" in out
    monkeypatch.setenv("IONOS_API_KEY", "a.b")
    code, out, _err = run("check")
    assert code == 1 and "FAIL     acme dns          IONOS refuses the API key (HTTP 401)" in out


def test_command_dns_test_needs_name_and_provider(run, monkeypatch):
    for name in ("*.example.org", "example", "example.org/x", "a." * 117 + "example.org"):
        assert run("acme-dns-test", name)[0] == 1
    monkeypatch.setenv("ACME_DNS_PROVIDER", "none")
    code, _out, err = run("acme-dns-test", "example.org")
    assert code == 2 and "ACME_DNS_PROVIDER" in err
    assert run.fake.calls == []


def test_size_of_an_answer_is_limited():
    """The provider goes through the same limits as the others."""
    big = httpx.Response(200, content=b"[" + b" " * (17 * 1024 * 1024) + b"]")
    fake = FakeIonos()
    fake.hook = lambda r: big
    with Ionos(KEY, timeout=READ_TIMEOUT, transport=fake.transport()) as c, pytest.raises(ProviderError) as exc:
        c.zones()
    assert exc.value.kind == "protocol" and ionos.BASE_URL.startswith("https://")
