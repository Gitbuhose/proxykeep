# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent (proxykeep/target/proxykeep-agent) and its set-up line, run as the programs they are
against a real port of ProxyKeep, with a folder in place of / and, where needed, stand-ins for
systemctl and crontab. The CI runs these tests also with the oldest Python on a target
(PROXYKEEP_TEST_RECEIVER_PYTHON), and the whole way once with a real systemd."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import runpy
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_agents import KEY, Site, free_port, port  # noqa: F401 - fixture

from proxykeep.agents import deliver, server, setup, targets

PROGRAMS = Path(setup.__file__).parent.parent / "target"
PYTHON = os.environ.get("PROXYKEEP_TEST_RECEIVER_PYTHON") or sys.executable
AGENT = runpy.run_path(str(PROGRAMS / "proxykeep-agent"), run_name="agent")          # constants and small functions


class Box:
    """A machine: a folder in place of /."""

    def __init__(self, folder, site, state):
        self.root, self.site, self.state = folder, site, state
        self.identity = state.agents.identity()
        self.address = f"127.0.0.1:{state.settings.agent_port}"
        self.tls, self.log = folder / "tls", folder / "tools.log"
        for name in ("tls", "bin", "etc/systemd/system", "run/systemd/system"):
            (folder / name).mkdir(parents=True)
        self.tool("systemctl", "exit 0")
        self.tool("crontab", "echo 'no crontab for root' >&2; exit 1")          # never the one of this machine

    def tool(self, name, text):
        path = self.root / "bin" / name
        path.write_text(f"#!/bin/sh\necho \"{name} $*\" >> {self.log}\n{text}\n")
        path.chmod(0o755)

    def tools(self):
        """What was called; asking for the crontab does not count."""
        return [x for x in (self.log.read_text().splitlines() if self.log.exists() else []) if x != "crontab -l"]

    def form(self, target_id=None, **value):
        """What part c of the stage enters in a form."""
        value = value or {"receive": {"fullchain": str(self.tls / "full.pem"), "key": str(self.tls / "key.pem")}}
        row = next(r for r in self.site.rows() if r.id == (target_id or self.site.target))
        targets.edit(self.site.engine, row.id, row.name, True, json.dumps(value))

    def code(self, target_id=None):
        target_id = target_id or self.site.target
        return f"{target_id}.{targets.new_code(self.site.engine, target_id)}"

    def run(self, *args, **kw):
        r = subprocess.run([PYTHON, "-I", str(PROGRAMS / "proxykeep-agent"), "--root", str(self.root), *args],
                           capture_output=True, text=True, timeout=60, **kw)
        assert "Traceback" not in r.stderr, r.stderr
        return r.returncode, r.stdout, r.stderr

    def install(self, code=None, address=None, sha256=None):
        return self.run("install", str(PROGRAMS), address or self.address, sha256 or self.identity.sha256,
                        env={**os.environ, "PROXYKEEP_CODE": code or self.code()})

    def etc(self, target_id=None):
        return self.root / "etc/proxykeep-agent" / f"{target_id or self.site.target}-{self.identity.sha256[:8]}"

    def offer(self, **kw):
        [delivery], payload, sha = self.site.offer(now=targets.now_utc(), **kw)
        return delivery, payload.reveal(), sha

    def files(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*")
                      if p.is_file() and p.parts[len(self.root.parts)] not in ("bin", "tools.log"))


@pytest.fixture
def box(port, tmp_path):  # noqa: F811
    site, _, state = port
    b = Box(tmp_path / "box", site, state)
    b.form()
    return b


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def command(tmp_path, text):
    """A receiving command of a service: a script."""
    path = tmp_path / "take"
    path.write_text(f"#!/bin/sh\n{text}\n")
    path.chmod(0o755)
    return str(path)


# --- the way a certificate goes ----------------------------------------------------------------------

def test_from_the_line_to_the_files(box):
    code, out, err = box.install()
    assert (code, err) == (0, ""), out
    assert 'Connected with ProxyKeep as "svc"' in out and "settings ok" in out and "First look: nothing waits" in out
    row = box.site.rows()[0]
    assert row.paired and row.version == AGENT["VERSION"] == setup.agent_version()
    assert mode(box.etc()) == mode(box.etc().parent) == 0o700 and mode(box.etc() / "agent.json") == 0o600
    assert mode(box.root / "usr/local/sbin/proxykeep-agent") == 0o755
    assert box.tools() == ["systemctl daemon-reload", "systemctl enable proxykeep-agent.timer",
                           "systemctl restart proxykeep-agent.timer"]
    unit = (box.root / "etc/systemd/system/proxykeep-agent.service").read_text()
    assert "ExecStart=/usr/local/sbin/proxykeep-agent run --timer\n" in unit

    assert box.run("run", "--timer") == (0, "", "")                         # nothing waits, nothing said
    delivery, pem, sha = box.offer()
    code, out, err = box.run("run", "--timer")
    assert code == 0 and re.fullmatch(rf"svc \[\S+\]: ok \S+ {sha}\n", out) and err == ""
    got = box.site.log(delivery)
    assert (got.status, got.color, got.kind) == ("done", "green", "ok") and box.site.rows()[0].last_sha256 == sha
    assert (box.tls / "key.pem").read_text().split() == KEY.split() and mode(box.tls / "key.pem") == 0o600
    assert (box.tls / "full.pem").read_text().startswith("-----BEGIN CERTIFICATE")
    again, _, _ = box.site.offer(now=targets.now_utc())                     # a new leaf, so "ok" once more
    assert box.run("run")[0] == 0 and box.site.log(again[0]).color == "green"
    secret = KEY.splitlines()[5]
    holders = [f for f in box.files() if secret in (box.root / f).read_text("latin-1")]
    assert sorted(holders) == ["tls/key.pem", "tls/key.pem.prev"]


def test_what_waits_comes_with_the_line(box):
    """Set up again after the target lost its token: the certificate offered since comes at once."""
    box.install()
    delivery, _, sha = box.offer()
    code, out, _ = box.install()
    assert code == 0 and f"First look: ok" in out and sha in out  # noqa: F541
    assert box.site.log(delivery).color == "green"


def test_a_command_of_the_service(box, tmp_path):
    taken = tmp_path / "taken"
    text = command(tmp_path, f"cat > {taken}; echo note >&2; echo \"ok 2027-12-01T00:00:00Z $(cat {tmp_path}/sha)\"")
    box.form(command=f"{text} 'two words'")
    code, out, _ = box.install()
    assert code == 0 and f"Certificates go to: {text} 'two words'" in out and not (box.etc() / "receive.conf").exists()
    delivery, pem, sha = box.offer()
    (tmp_path / "sha").write_text(sha)
    code, out, err = box.run("run", "--timer")
    assert code == 0 and "ok 2027-12-01" in out and err == "note\n"          # its messages go to the journal
    assert taken.read_text() == pem and box.site.log(delivery).color == "green"


def test_a_refusal_is_told_on_both_sides_and_tried_again(box):
    box.form(receive={"fullchain": str(box.tls / "full.pem"), "key": str(box.tls / "key.pem"),
                      "names": "other.example.net"})
    box.install()
    delivery, _, _ = box.offer()
    code, out, err = box.run("run", "--timer")
    assert code == 1 and "refused: the certificate does not cover other.example.net" in err and out == ""
    got = box.site.log(delivery)
    assert (got.status, got.color, got.exit_status) == ("waiting", "red", 1)
    assert box.run("run", "--timer") == (0, "", "")                         # not before its time
    (box.etc() / "receive.conf").write_text((box.etc() / "receive.conf").read_text().replace("names", "#names"))
    assert box.run("run")[0] == 0 and box.site.log(delivery).color == "green"                       # by hand at once


def test_a_result_that_does_not_arrive(box, monkeypatch):
    box.install()
    delivery, _, _ = box.offer()
    report = deliver.report
    monkeypatch.setattr(deliver, "report", lambda *a, **kw: 1 / 0)
    code, _, err = box.run("run")
    assert code == 1 and "not reported: " in err and "HTTP 500" in err and "(exit 0)" in err
    monkeypatch.setattr(deliver, "report", report)
    code, out, _ = box.run("run")
    assert code == 0 and "unchanged" in out and box.site.log(delivery).color == "green"


@pytest.mark.parametrize("text, code, line", [
    ("cat > /dev/null; echo 'refused: no'; exit 1", 1, "refused: no"),
    ("exit 0", 0, ""),                                                      # does not even read its input
    ("echo one; echo two", 0, "one\n..."),
    ("cat", 0, "x" * 1000),
    ("printf 'a\\033b\\351\\n'", 0, "a?b?"),
    ("yes | head -c 100000", 0, "y\n..."),
    ("kill -9 $$", -9, ""),
    ("echo there; (sleep 20) & exit 0", 0, "there"),                        # a child stays in the background
    ("/no/such/command", 127, ""),
])
def test_whatever_a_command_does(tmp_path, text, code, line):
    began = time.monotonic()
    assert AGENT["call"](AGENT["Places"](), ["/bin/sh", "-c", text], b"x" * 200000) == (code, line)
    assert time.monotonic() - began < 5


def test_a_command_without_an_end_is_stopped_with_its_children(tmp_path):
    mark = tmp_path / "late"
    code, line = AGENT["call"](AGENT["Places"](), ["/bin/sh", "-c", f"(sleep 2; touch {mark}) & wait"], b"", 0.5)
    assert code == -1 and line.startswith("error: the receiving command did not end")
    time.sleep(2)
    assert not mark.exists()


# --- who it talks to -----------------------------------------------------------------------------------

def test_nothing_goes_to_another_server(box, caplog):
    wrong = box.identity.sha256[:8] + "0" * 56
    caplog.set_level("DEBUG")
    code, _, err = box.install(sha256=wrong)
    assert code == 1 and "is not the ProxyKeep of the set-up line" in err and "nothing was sent" in err
    assert not [r for r in caplog.records if "agent" in r.getMessage()] and not box.site.rows()[0].paired
    shutil.rmtree(box.root / "etc/proxykeep-agent")
    box.install()
    state = json.loads((box.etc() / "agent.json").read_text())
    (box.etc() / "agent.json").write_text(json.dumps({**state, "sha256": wrong}))
    box.offer()
    code, out, err = box.run("run")
    assert code == 1 and "nothing was sent" in err and box.run("status")[0] == 1


def test_unreachable(box):
    box.install()
    state = json.loads((box.etc() / "agent.json").read_text())
    (box.etc() / "agent.json").write_text(json.dumps({**state, "address": f"127.0.0.1:{free_port()}"}))
    code, _, err = box.run("run", "--timer")
    assert code == 1 and "cannot be reached (Connection refused)" in err


def test_a_wrong_code_leaves_the_machine_as_it_was(box):
    before = box.files()
    code, _, err = box.install(code=f"{box.site.target}.{'x' * 22}")
    assert code == 1 and "does not accept the code" in err
    assert box.files() == before and not box.etc().parent.exists() and box.tools() == []
    for bad in (" ", "x", "x" * 22, f"0.{'x' * 22}", f"1.{'x' * 21}$"):
        assert "is not complete" in box.install(code=bad)[2]


def test_a_removed_target(box):
    box.install()
    targets.remove(box.site.engine, box.site.target)
    code, _, err = box.run("run", "--timer")
    assert code == 1 and f"proxykeep-agent remove {box.etc().name}" in err
    assert box.run("remove", "9-00000000")[0] == 1 and box.etc().exists()
    code, out, _ = box.run("remove", box.etc().name)
    assert code == 0 and "No target is left" in out and not box.etc().exists()
    code, _, err = box.run("run", "--timer")
    assert code == 1 and "nothing is set up" in err


# --- pasted again --------------------------------------------------------------------------------------

def test_pasted_again_it_keeps_the_token_and_takes_the_new_settings(box):
    box.install()
    token = json.loads((box.etc() / "agent.json").read_text())["token"]
    first = (box.etc() / "receive.conf").read_text()
    delivery, _, _ = box.offer()
    box.form(receive={"fullchain": str(box.tls / "new.pem"), "key": str(box.tls / "key.pem")})
    assert box.install()[0] == 0
    assert json.loads((box.etc() / "agent.json").read_text())["token"] == token
    assert "new.pem" in (box.etc() / "receive.conf").read_text()
    assert (box.etc() / "receive.conf.prev").read_text() == first
    assert box.site.log(delivery).color == "green" and (box.tls / "new.pem").exists()
    assert box.install()[0] == 0                                            # same settings: nothing to keep
    assert (box.etc() / "receive.conf.prev").read_text() == first


def test_the_same_line_repairs_a_lost_answer(box, monkeypatch):
    real, line = server.AgentApi._pair, box.code()

    def lost(self, *args):
        real(self, *args)
        raise RuntimeError
    monkeypatch.setattr(server.AgentApi, "_pair", lost)
    code, _, err = box.install(line)
    assert code == 1 and "HTTP 500" in err and box.site.rows()[0].paired
    monkeypatch.setattr(server.AgentApi, "_pair", real)
    assert box.install(line)[0] == 0 and box.run("run")[0] == 0


@pytest.mark.parametrize("nothing", [None, "{}", "[", "[1]"])
def test_without_settings_in_proxykeep(box, nothing):
    targets.edit(box.site.engine, box.site.target, "svc", True, nothing)
    code, out, _ = box.install()
    assert code == 1 and "has no settings for this target" in out and "Installed, but see above" in out
    (box.etc() / "receive.conf").write_text(f"[receive]\nfullchain = {box.tls}/a.pem\nkey = {box.tls}/k.pem\n")
    assert box.install()[0] == 0 and "a.pem" in (box.etc() / "receive.conf").read_text()    # by hand: stays


def test_settings_that_do_not_fit_the_machine(box):
    box.form(receive={"fullchain": "/no/such/folder/full.pem", "key": "/no/such/folder/key.pem"})
    code, out, _ = box.install()
    assert code == 1 and "/no/such/folder: No such file or directory" in out and "First look" not in out
    assert box.site.rows()[0].paired and box.run("status")[0] == 1


@pytest.mark.parametrize("values", [{"reload": "a\n[x]"}, {"names": "a # b"}, {"owner": " x"}, {"other": "x"},
                                    {"key": 5}, ["key"]])
def test_settings_that_would_break_the_file_are_refused(values):
    with pytest.raises(AGENT["Failed"]):
        AGENT["conf_text"]("svc", values)


def test_two_targets_on_one_machine(box, tmp_path):
    other, _ = box.site.add("other", paired=False)
    box.form(other, command=command(tmp_path, "cat > /dev/null; echo 'refused: closed'; exit 1"))
    assert box.install()[0] == 0 and box.install(code=box.code(other))[0] == 0
    ids, _, sha = box.site.offer(now=targets.now_utc())
    code, out, err = box.run("run", "--timer")
    assert code == 1 and sha in out and "other [" in err and "refused: closed" in err
    assert [box.site.log(i).color for i in sorted(ids)] == ["red", "green"] or \
        [box.site.log(i).color for i in sorted(ids)] == ["green", "red"]
    box.run("remove", box.etc(other).name)
    code, out, _ = box.run("status")
    assert code == 0 and "svc [" in out and "other" not in out and "reachable, the right one" in out


def test_a_busy_run(box):
    box.install()
    fd = os.open(box.etc().parent, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_SH)
    box.offer()
    began = time.monotonic()
    assert box.run("run", "--timer") == (0, "", "") and time.monotonic() - began < 5
    os.close(fd)
    assert "ok" in box.run("run", "--timer")[1]


def test_nobody_reads_the_output(box):
    """The first target has something to say, and its reader is gone: the second one still gets its turn."""
    other, _ = box.site.add("other", paired=False)
    box.form(other, receive={"fullchain": str(box.tls / "o.pem"), "key": str(box.tls / "ok.pem")})
    box.install()
    box.install(code=box.code(other))
    targets.remove(box.site.engine, box.site.target)
    delivery, _, _ = box.offer()
    out, into = os.pipe()
    os.close(out)
    subprocess.run([PYTHON, "-I", str(PROGRAMS / "proxykeep-agent"), "--root", str(box.root), "run", "--timer"],
                   stdout=into, stderr=into, timeout=60)
    os.close(into)
    assert box.site.log(delivery).color == "green"


def test_a_command_that_prints_what_it_reads(box):
    box.form(command="cat")
    box.install()
    delivery, _, _ = box.offer()
    _, out, err = box.run("run")
    assert "BEGIN CERTIFICATE" in out + err and not any(x in out + err for x in KEY.splitlines())
    assert box.site.log(delivery).kind == "unparsed"


def test_damaged_state(box):
    box.install()
    (box.etc() / "agent.json").write_text("{")
    assert "damaged or missing" in box.run("run")[2] and box.run("status")[0] == 1
    assert box.install(code=f"{box.site.target}.{'x' * 22}")[0] == 1 and (box.etc() / "receive.conf").exists()
    assert box.install()[0] == 0 and box.run("run")[0] == 0                 # the line repairs it


# --- timer, cron, uninstall ------------------------------------------------------------------------------

def test_uninstall_with_systemd(box):
    box.install()
    box.offer()
    box.run("run")
    box.log.unlink()
    code, out, _ = box.run("uninstall")
    assert code == 0 and "installed certificates stay" in out
    assert box.files() == ["tls/full.pem", "tls/key.pem"]
    assert box.tools() == ["systemctl disable --now proxykeep-agent.timer", "systemctl daemon-reload",
                           "systemctl reset-failed proxykeep-agent.service"]
    assert "nothing is set up" in box.run("uninstall")[2]


def test_a_systemctl_that_fails(box):
    box.tool("systemctl", "echo broken >&2; exit 1")
    code, _, err = box.install()
    assert code == 1 and "systemctl daemon-reload failed: broken" in err
    box.tool("systemctl", "exit 0")
    assert box.install()[0] == 0


def test_cron_folder(box):
    shutil.rmtree(box.root / "run/systemd")
    (box.root / "etc/cron.d").mkdir()
    assert "cron, if it runs here, starts it" in box.install()[1]
    path = box.root / "etc/cron.d/proxykeep-agent"
    assert path.read_text() == ("*/5 * * * * root /usr/local/sbin/proxykeep-agent run --timer 2>&1 | "
                                "logger -t proxykeep-agent\n") and mode(path) == 0o644
    assert box.run("uninstall")[0] == 0 and not path.exists() and box.tools() == []


CRONTAB = """case $1 in
-l) [ -e {tab} ] || {{ echo "{none}" >&2; exit 1; }}; cat {tab};;
-) cat > {tab};;
esac"""


@pytest.mark.parametrize("none", ["no crontab for root", "crontab: can't open 'root': No such file or directory"])
@pytest.mark.parametrize("before", ["", "MAILTO=x\n1 2 * * * /bin/other run\n"])
def test_crontab(box, none, before):
    shutil.rmtree(box.root / "run/systemd")
    tab = box.root / "tab"
    box.tool("crontab", CRONTAB.format(tab=tab, none=none))
    if before:
        tab.write_text(before)
    for _ in range(2):
        assert box.install()[0] == 0
        assert tab.read_text() == (before + "*/5 * * * * /usr/local/sbin/proxykeep-agent run --timer 2>&1 | "
                                   "logger -t proxykeep-agent\n")
    assert box.run("uninstall")[0] == 0 and tab.read_text() == before


def test_a_crontab_that_cannot_be_read_is_not_replaced(box):
    shutil.rmtree(box.root / "run/systemd")
    box.tool("crontab", "[ \"$1\" = -l ] && { echo 'permission denied' >&2; exit 1; }; touch " + str(box.root / "gone"))
    code, _, err = box.install()
    assert code == 1 and "cannot be read: permission denied" in err and not (box.root / "gone").exists()


def test_moved_from_the_crontab_to_the_cron_folder(box):
    shutil.rmtree(box.root / "run/systemd")
    tab = box.root / "tab"
    box.tool("crontab", CRONTAB.format(tab=tab, none="no crontab for root"))
    box.install()
    (box.root / "etc/cron.d").mkdir()
    box.install()
    assert tab.read_text() == "" and (box.root / "etc/cron.d/proxykeep-agent").exists()
    (box.root / "run/systemd/system").mkdir(parents=True)
    box.install()
    assert not (box.root / "etc/cron.d/proxykeep-agent").exists()


def test_uninstall_after_the_settings_were_deleted_by_hand(box):
    box.install()
    shutil.rmtree(box.etc().parent)
    assert box.run("uninstall")[0] == 0 and box.files() == []


def test_no_timer_of_any_kind(box, monkeypatch):
    places = AGENT["Places"](str(box.root / "empty"))
    places.path = "/nonexistent"
    assert "neither systemd nor cron" in AGENT["schedule"](places)


# --- the set-up line ---------------------------------------------------------------------------------------

def test_the_code_is_in_no_list_of_processes(box, tmp_path):
    """Every user of a machine sees the arguments of all commands. The line waits here for a run that is
    busy, and its code must not be among them."""
    box.install()
    fd = os.open(box.etc().parent, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    whole, code = line_for(box), box.code()
    assert whole.startswith("PROXYKEEP_CODE=") and whole.count(whole.split()[0].split("=")[1]) == 1
    process = subprocess.Popen([PYTHON, "-I", str(PROGRAMS / "proxykeep-agent"), "--root", str(box.root), "install",
                                str(PROGRAMS), box.address, box.identity.sha256], stdout=subprocess.DEVNULL,
                               env={**os.environ, "PROXYKEEP_CODE": code})
    time.sleep(1)
    seen = b" ".join(p.read_bytes() for p in Path("/proc").glob(f"{process.pid}/**/cmdline"))
    os.close(fd)
    assert b"install" in seen and code.encode() not in seen and process.wait(30) == 0


def line_for(box, pin=None):
    """The line as it is pasted, with the root folder of the test put into the script on its way."""
    code = targets.new_code(box.site.engine, box.site.target)
    return setup.line(box.address, pin or box.identity.key_pin, box.site.target, code)


@pytest.mark.skipif(not shutil.which("curl") or not os.access("/usr/bin/python3", os.X_OK), reason="needs curl")
def test_the_line(box, tmp_path, monkeypatch):
    real = setup.SCRIPT
    assert '/proxykeep-agent" install' in real
    monkeypatch.setattr(setup, "SCRIPT", real.replace('/proxykeep-agent" install',
                                                      f'/proxykeep-agent" --root "{box.root}" install'))
    box.state.agents.stop()
    assert box.state.agents.start()                                         # with the script above
    (box.root / "bin/id").write_text("#!/bin/sh\necho 0\n")
    (box.root / "bin/id").chmod(0o755)
    env = {"PATH": f"{box.root}/bin:{os.environ['PATH']}", "TMPDIR": str(tmp_path / "t")}
    (tmp_path / "t").mkdir()

    def paste(text):
        return subprocess.run(["/bin/sh", "-c", text], capture_output=True, text=True, timeout=60, env=env)
    r = paste(line_for(box, "A" * 43 + "="))
    assert r.stdout == "" and "pinned" in r.stderr.lower() and not box.site.rows()[0].paired
    r = paste(line_for(box))
    assert r.returncode == 0 and "Done" in r.stdout and r.stderr == "", r.stderr
    for name in ("proxykeep-agent", "proxykeep-receive"):
        folder = box.root / ("usr/local/sbin" if name == "proxykeep-agent" else "usr/local/lib/proxykeep-agent")
        assert (folder / name).read_bytes() == (PROGRAMS / name).read_bytes()
    assert list((tmp_path / "t").iterdir()) == []
    (box.root / "bin/id").write_text("#!/bin/sh\necho 1000\n")
    r = paste(line_for(box))
    assert r.returncode == 1 and r.stderr == "Paste this line as root.\n"


def test_the_script(box, port):  # noqa: F811
    _, ask, _ = port
    conn = ask.connect()
    conn.request("GET", "/agent")
    r = conn.getresponse()
    text = r.read().decode()
    assert r.status == 200 and r.getheader("cache-control") == "no-store"
    assert len(text) < 100_000                                              # one argument of a command: 128 KiB
    assert f"install \"$new\" '{box.address}' '{box.identity.sha256}'\n" in text and "@" + "address@" not in text
    conn.close()
    for host in ("x'; reboot; '", "a b", "", "a/b", "[::1", "x:", "x:123456"):
        conn = ask.connect()
        conn.putrequest("GET", "/agent", skip_host=True)
        conn.putheader("Host", host)
        conn.endheaders()
        assert conn.getresponse().status == 400
        conn.close()
    script = setup.Script()
    for host, address in (("svc.example.org", "svc.example.org:443"), ("[2001:db8::1]:8439", "[2001:db8::1]:8439"),
                          ("[2001:db8::1]", "[2001:db8::1]:443")):
        assert f"'{address}'" in script.text(host, "0" * 64) and AGENT["ADDRESS_RE"].fullmatch(address)
    # of a script that was cut off on its way nothing runs
    for end in range(0, len(text) - 5, 997):
        r = subprocess.run(["/bin/sh", "-c", text[:end], ], capture_output=True, text=True, timeout=10)
        assert "Paste" not in r.stderr and "set-up line" not in r.stdout + r.stderr


def test_every_change_gets_a_new_version():
    """A target shows which version it has; the same number for another file would hide an old one."""
    digest = hashlib.sha256(b"".join((PROGRAMS / n).read_bytes() for n in ("proxykeep-agent", "proxykeep-receive")))
    assert (setup.agent_version(), digest.hexdigest()) == (
        "1", "890e4af7f4248b2225ac21d5fefc83df4193a1835b8bc049e085ae314de1e553"), \
            "raise VERSION in proxykeep-agent once per release, then enter the new checksum here"


def test_usage(box):
    assert box.run("--version") == (0, AGENT["VERSION"] + "\n", "") and "uninstall" in box.run("--help")[1]
    assert box.run("fly")[0] == 1 and box.run("status")[0] == 1
