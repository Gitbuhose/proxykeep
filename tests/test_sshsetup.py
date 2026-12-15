# SPDX-License-Identifier: GPL-3.0-or-later
"""The setup block of an SSH target (stage 3c): the text is run in a real shell, with `id`,
`getent` and `su` replaced so it works in a temporary home."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from datetime import UTC, datetime
from html import unescape

import pytest
from sshhelp import asyncssh
from test_sshpush_sshd import SSHD, _target, payload, sshd  # noqa: F401 - fixtures
from test_targets_web import HOST_LINE, Scanner, confirm_fields, form, rows

from proxykeep import config, sshpush, sshsetup, sshtargets

from webhelp import make_client, setup_account, token

PUBLIC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRlc3Q proxykeep"
RECEIVER = "/usr/local/sbin/proxykeep-receive"
LINE = f'from="192.0.2.10",restrict,command="{RECEIVER}" {PUBLIC}'
OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG90aGVy someone@example.org"


class Box:
    """A home folder and stand-ins for the commands that look at real users."""

    def __init__(self, tmp_path, user):
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.su_log = tmp_path / "su.log"
        self.stub("id", f"echo {user}")
        self.stub("getent", f'[ "$1 $2" = "passwd {user}" ] && echo "{user}:x:0:0::{self.home}:/bin/sh"')
        self.stub("su", f'echo "$*" >> {self.su_log}; exec /bin/sh')

    def stub(self, name, text):
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{text}\n")
        path.chmod(0o755)

    @property
    def keys(self):
        return self.home / ".ssh" / "authorized_keys"

    def run(self, text, shell="sh"):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": "/nonexistent"}
        return subprocess.run([shell], input=text, env=env, capture_output=True, text=True, timeout=30)


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path, "root")


def make(user="root", receiver=RECEIVER, source="192.0.2.10", public=PUBLIC):
    return sshsetup.block(user, receiver, public, source, "address ProxyKeep comes from")


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_new_file(box):
    r = box.run(make())
    assert (r.returncode, r.stderr) == (0, "")
    assert box.keys.read_text() == LINE + "\n"
    assert (mode(box.keys), mode(box.keys.parent)) == (0o600, 0o700)
    assert f"{box.keys}: 1 lines, 1 for ProxyKeep" in r.stdout
    assert os.listdir(box.keys.parent) == ["authorized_keys"]         # no temporary file left


def test_again_replaces_only_its_line(box):
    """Other keys, comments and a last line without line break stay; a second run changes nothing."""
    box.keys.parent.mkdir()
    box.keys.parent.chmod(0o755)                      # whatever umask an earlier test left
    box.keys.write_text(f"# set up for proxykeep\n  # indented, for proxykeep\n"
                        f'from="198.51.100.1",command="/old" ssh-ed25519 AAAAold proxykeep\n\n'
                        f"ssh-ed25519 AAAAother not-proxykeep\n{OTHER}")
    want = (f"# set up for proxykeep\n  # indented, for proxykeep\n\n"
            f"ssh-ed25519 AAAAother not-proxykeep\n{OTHER}\n{LINE}\n")
    r = box.run(make())
    assert r.returncode == 0 and box.keys.read_text() == want
    assert box.run(make()).returncode == 0 and box.keys.read_text() == want
    assert mode(box.keys) == 0o600 and mode(box.keys.parent) == 0o755   # an existing folder keeps its mode


def test_symbolic_link_is_followed(box, tmp_path):
    real = tmp_path / "shared"
    real.mkdir()
    (real / "keys").write_text(OTHER + "\n")
    box.keys.parent.mkdir()
    box.keys.symlink_to(real / "keys")
    assert box.run(make()).returncode == 0
    assert box.keys.is_symlink() and (real / "keys").read_text() == f"{OTHER}\n{LINE}\n"


def test_failed_write_keeps_the_old_file(box):
    """E.g. a full disk: the old file stays as it was, no temporary file is left."""
    box.keys.parent.mkdir()
    box.keys.write_text(OTHER + "\n")
    box.stub("awk", "echo partial; exit 2")
    assert box.run(make()).returncode != 0
    assert box.keys.read_text() == OTHER + "\n" and os.listdir(box.keys.parent) == ["authorized_keys"]


def test_wrong_user_changes_nothing(tmp_path):
    box = Box(tmp_path, "someone")
    r = box.run(make())
    assert r.returncode == 1 and "run this block as root" in r.stderr and not box.keys.parent.exists()


def test_other_user_runs_as_that_user(tmp_path):
    box = Box(tmp_path, "deploy")
    assert box.run(make(user="deploy")).returncode == 0
    assert box.su_log.read_text() == "-s /bin/sh deploy\n" and box.keys.read_text() == LINE + "\n"


def test_placeholder_changes_nothing_until_replaced(box):
    text = make(source=None)
    r = box.run(text)
    assert r.returncode == 1 and "enter the address" in r.stderr and not box.keys.parent.exists()
    assert box.run(text.replace("<address ProxyKeep comes from>", "192.0.2.10")).returncode == 0
    assert box.keys.read_text() == LINE + "\n"


def test_an_error_does_not_end_the_session(box):
    r = box.run(make(source=None) + "echo still here\n")
    assert r.stdout == "still here\n" and r.returncode == 0


@pytest.mark.parametrize("command", ["/opt/a b/x --env-file '/etc/x y'", "/x $(touch /tmp/pk-no) `id` $HOME",
                                     "/x !! !1 %s {user} ; # ~ <a> & |", "PROXYKEEP"])
@pytest.mark.parametrize("shell", ["sh", "bash"])
def test_command_arrives_unchanged(box, command, shell):
    if not shutil.which(shell):
        pytest.skip(f"no {shell}")
    assert sshsetup.check_receiver(command) == (command, [])
    assert box.run(make(receiver=command), shell).returncode == 0
    assert box.keys.read_text() == f'from="192.0.2.10",restrict,command="{command}" {PUBLIC}\n'


@pytest.mark.parametrize(("text", "want", "key"), [
    ("", None, None), ("   ", None, None), (f" {RECEIVER} ", RECEIVER, None), ("/" + "x" * 254, "/" + "x" * 254, None),
    ("/" + "x" * 255, None, "targets.err.receiver_long"), ('/x "a"', None, "targets.err.receiver"),
    ("/x\\", None, "targets.err.receiver"), ("/x\ny", None, "targets.err.receiver"),
    ("/x\n", None, "targets.err.receiver"),
    ("/x\ty", None, "targets.err.receiver"), ("/x\x7f", None, "targets.err.receiver"),
    ("/über", None, "targets.err.receiver"),
])
def test_check_receiver(text, want, key):
    command, problems = sshsetup.check_receiver(text)
    assert [p.key for p in problems] == ([key] if key else [])
    if not key:
        assert command == want


# --- against a real sshd ---------------------------------------------------------------------------

@pytest.mark.skipif(SSHD is None, reason="no OpenSSH sshd installed")
def test_block_lets_a_push_through(sshd, payload, tmp_path):  # noqa: F811
    """The whole way: the block writes authorized_keys, sshd takes key, address and command."""
    box = Box(tmp_path, "root")
    key = asyncssh.generate_private_key("ssh-ed25519")
    public = " ".join(key.export_public_key().decode().split()[:2]) + " proxykeep"
    out = sshd["out"]
    receiver = tmp_path / "receiver.sh"                               # from the fixture
    keys = tmp_path / "authorized_keys"                               # the file sshd reads
    box.keys.parent.mkdir()
    box.keys.symlink_to(keys)
    client = sshpush.ClientKey(key, "", "")
    assert sshpush.push(_target(sshd), client, payload).kind == "auth"
    assert box.run(make(receiver=str(receiver), source="192.0.2.1", public=public)).returncode == 0
    assert sshpush.push(_target(sshd), client, payload).kind == "auth"        # not from there
    assert box.run(make(receiver=str(receiver), source="192.0.2.1,127.0.0.0/8", public=public)).returncode == 0
    assert sshpush.push(_target(sshd), client, payload).kind == "ok"
    assert out.read_text() == payload.reveal()
    assert keys.read_text().count(" proxykeep\n") == 1


# --- configuration ---------------------------------------------------------------------------------

@pytest.mark.parametrize(("value", "want"), [
    (None, None), ("", None), (" 192.0.2.10 ", "192.0.2.10"), ("192.0.2.10, 2001:DB8::0a", "192.0.2.10,2001:db8::a"),
    ("192.0.2.0/24", "192.0.2.0/24"), ("192.0.2.10,", "192.0.2.10"),
])
def test_ssh_source(value, want):
    assert config.load({} if value is None else {"SSH_SOURCE": value}).ssh_source == want


@pytest.mark.parametrize("value", ["docker.example.org", '192.0.2.10"', "192.0.2.10/24", "192.0.2", "*",
                                   "fe80::1%eth0"])
def test_ssh_source_refused(value):
    with pytest.raises(config.ConfigError, match="SSH_SOURCE"):
        config.load({"SSH_SOURCE": value})


# --- web interface ---------------------------------------------------------------------------------

@pytest.fixture
def site(settings_factory, tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519")
    path = tmp_path / "ssh_key"
    path.write_bytes(key.export_private_key())
    path.chmod(0o600)

    def build(**env):
        c = make_client(settings_factory(SSH_KEY_FILE=str(path), **env), scan=Scanner())
        setup_account(c)
        c.public = " ".join(key.export_public_key().decode().split()[:2]) + " proxykeep"
        return c
    return build


def shown(html):
    m = re.search(r'<pre class="[^"]*" id="setup-block">(.*?)</pre>', html, re.S)
    return unescape(m.group(1)) if m else None


def test_form_starts_with_the_generic_receiver(site):
    page = site().get("/targets").text
    assert f'name="receiver" value="{RECEIVER}"' in page


def test_confirm_page_and_target_page_show_the_block(site):
    c = site(SSH_SOURCE="192.0.2.10")
    r = c.post("/targets/new", data=form(c, receiver="/opt/r --x 'y'", username="deploy"))
    want = sshsetup.block("deploy", "/opt/r --x 'y'", c.public, "192.0.2.10", "")
    assert shown(r.text) == want and "setup-no-source" not in r.text
    assert c.post("/targets/new", data=confirm_fields(unescape(r.text))).status_code == 303
    [row] = rows(c)
    assert row.receiver == "/opt/r --x 'y'"
    page = c.get(f"/targets/{row.id}").text
    assert shown(page) == want and "setup-no-source" not in page


def test_without_source_the_page_says_so(site):
    c = site()
    c.post("/targets/new", data=form(c, host_key=HOST_LINE, receiver=RECEIVER))
    page = c.get(f"/targets/{rows(c)[0].id}").text
    assert "setup-no-source" in page and "from='<address ProxyKeep connects from>'" in shown(page)


@pytest.mark.parametrize(("env", "want"), [({"SSH_SOURCE": "192.0.2.10"}, "192.0.2.10"),
                                           ({}, "<address ProxyKeep connects from>")])
def test_key_line_shows_the_source(site, env, want):
    assert f'from="{want}",restrict' in unescape(site(**env).get("/targets").text)


def test_target_without_receiver_asks_for_it(site):
    """As after the update: the targets there before have none."""
    c = site(SSH_SOURCE="192.0.2.10")
    c.post("/targets/new", data=form(c, host_key=HOST_LINE, receiver=""))
    [row] = rows(c)
    page = c.get(f"/targets/{row.id}").text
    assert row.receiver is None and "setup-no-receiver" in page and shown(page) is None
    data = {"csrf_token": token(page, f"/targets/{row.id}"), "name": "ck", "username": "root", "receiver": "/opt/r"}
    assert c.post(f"/targets/{row.id}", data=data).status_code == 303
    assert rows(c)[0].receiver == "/opt/r" and 'command="/opt/r"' in shown(c.get(f"/targets/{row.id}").text)


def test_bad_receiver_is_refused_and_kept_in_the_form(site):
    c = site()
    bad = '/x "><b>'
    r = c.post("/targets/new", data=form(c, host_key=HOST_LINE, receiver=bad))
    assert r.status_code == 400 and rows(c) == [] and 'value="/x &#34;&gt;&lt;b&gt;"' in r.text
    c.post("/targets/new", data=form(c, host_key=HOST_LINE, receiver="/opt/r"))
    [row] = rows(c)
    tok = token(c.get(f"/targets/{row.id}").text, f"/targets/{row.id}")
    r = c.post(f"/targets/{row.id}", data={"csrf_token": tok, "name": "ck", "username": "root", "receiver": bad})
    assert r.status_code == 400 and 'value="/x &#34;&gt;&lt;b&gt;"' in r.text
    assert rows(c)[0].receiver == "/opt/r" and 'command="/opt/r"' in shown(r.text)     # the stored one


def test_no_block_without_client_key(settings_factory):
    c = make_client(settings_factory(), scan=Scanner())
    setup_account(c)
    c.post("/targets/new", data=form(c, host_key=HOST_LINE, receiver=RECEIVER))
    page = c.get(f"/targets/{rows(c)[0].id}").text
    assert shown(page) is None and "setup-no-receiver" not in page and 'href="/targets#client-key"' in page


def test_answer_keeps_the_receiver(engine):
    from proxykeep.db import migrate
    migrate.migrate(engine)
    checked = sshtargets.Checked(name="a", host="198.51.100.45", username="root", receiver="/opt/r")
    new = sshtargets.add(engine, checked, HOST_LINE, True)
    sshtargets.record_answer(engine, new, datetime(2027, 1, 1, tzinfo=UTC), "ab" * 32)
    with engine.connect() as conn:
        assert sshtargets.get(conn, new).receiver == "/opt/r"
