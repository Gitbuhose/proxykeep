# SPDX-License-Identifier: GPL-3.0-or-later
"""The setup block of an SSH target (stage 3c): the text is run in a real shell, with `id`,
`getent` and `su` replaced so it works in a temporary home."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
from datetime import UTC, datetime
from html import unescape
from pathlib import Path

import pytest
from sshhelp import asyncssh
from test_sshpush_sshd import SSHD, _target, payload, sshd  # noqa: F401 - fixtures
from test_targets_web import HOST_LINE, Scanner, confirm_fields, form, rows

from proxykeep import config, sshpush, sshsetup, sshtargets

from webhelp import make_client, setup_account, token

PUBLIC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRlc3Q proxykeep"
RECEIVER = "/bin/true"                             # must exist where the block runs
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
        self.stub("id", f'case "$*" in "-u"|"-u {user}") echo 0;; *) echo 1;; esac')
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
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": "/nonexistent", "LC_ALL": "C.UTF-8"}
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
    assert r.stdout.endswith(f"{box.keys}: 1 lines, one of them for ProxyKeep.\n")
    assert box.keys.read_text() == LINE + "\n"
    assert (mode(box.keys), mode(box.keys.parent)) == (0o600, 0o700)
    assert os.listdir(box.keys.parent) == ["authorized_keys"]         # no temporary file left


KEEP = f"""# set up for proxykeep
  # ssh-ed25519 AAAAoff proxykeep

ssh-ed25519 AAAAone not-proxykeep
ssh-ed25519 AAAAtwo admin key for proxykeep
from="198.51.100.7",command="/x  y" ssh-rsa AAAAthree backup@nas # proxykeep \t
command="echo {PUBLIC.split()[1]} " ssh-rsa\tAAAAfour names  the key
{OTHER}"""
GONE = ['from="198.51.100.1",command="/old" ssh-ed25519 AAAAold proxykeep', "ssh-rsa AAAAcrlf proxykeep\r",
        "ssh-rsa AAAAblank proxykeep  ", PUBLIC.rsplit(" ", 1)[0], PUBLIC.rsplit(" ", 1)[0] + " by hand",
        f'command="/x  y",no-pty {PUBLIC.replace(" ", chr(9))}', PUBLIC.replace(" ", "\t")[:-9] + "by\thand"]


@pytest.mark.parametrize("awk", ["awk", "mawk", "gawk", "busybox awk"])
def test_again_replaces_only_its_line(box, awk):
    """Other keys, comments and a last line without line break stay; a second run changes nothing."""
    if awk != "awk":
        if not shutil.which(awk.split()[0]):
            pytest.skip(f"no {awk}")
        box.stub("awk", f'exec {awk} "$@"')
    box.keys.parent.mkdir()
    box.keys.parent.chmod(0o755)                      # whatever umask an earlier test left
    box.keys.write_bytes("\n".join([*GONE, KEEP]).encode() + b" \xff")
    r = box.run(make())
    want = KEEP.encode() + b" \xff\n" + LINE.encode() + b"\n"
    assert r.returncode == 0 and box.keys.read_bytes() == want
    assert r.stderr == "".join(f"replaced: {line}\n" for line in GONE).replace("\r\n", "\n")
    assert box.run(make()).returncode == 0 and box.keys.read_bytes() == want
    assert mode(box.keys) == 0o600 and mode(box.keys.parent) == 0o755   # an existing folder keeps its mode


def test_symbolic_link_is_followed(box, tmp_path):
    real = tmp_path / "shared"
    real.mkdir()
    (real / "keys").write_text(OTHER + "\n")
    box.keys.parent.mkdir()
    box.keys.symlink_to(real / "keys")
    assert box.run(make()).returncode == 0
    assert box.keys.is_symlink() and (real / "keys").read_text() == f"{OTHER}\n{LINE}\n"


@pytest.mark.parametrize("what", ["awk", "write", "mktemp", "mv"])
def test_failure_keeps_the_old_file(box, what):
    """The old file stays as it was, no temporary file is left, and the block says so."""
    box.keys.parent.mkdir()
    box.keys.write_text(OTHER + "\n")
    box.stub(*{"awk": ("awk", "echo partial; exit 2"), "mktemp": ("mktemp", "exit 1"), "mv": ("mv", "exit 1"),
               "write": ("cat", "echo something else")}[what])       # what is read back is not what was written
    r = box.run(make())
    assert r.returncode != 0 and r.stderr.endswith("Nothing changed.\n") and "lines" not in r.stdout
    assert box.keys.read_text() == OTHER + "\n" and os.listdir(box.keys.parent) == ["authorized_keys"]


@pytest.mark.parametrize("what", ["folder", "dangling"])
def test_odd_authorized_keys(box, what):
    box.keys.parent.mkdir()
    if what == "folder":
        box.keys.mkdir()
    else:
        box.keys.symlink_to("/nonexistent/folder/keys")
    r = box.run(make())
    assert r.returncode == 1 and r.stderr.endswith("Nothing changed.\n") and str(box.keys) in r.stderr
    assert os.listdir(box.keys.parent) == ["authorized_keys"] and (what == "dangling" or not os.listdir(box.keys))


def test_wrong_user_changes_nothing(tmp_path):
    box = Box(tmp_path, "someone")
    r = box.run(make())
    assert r.returncode == 1 and r.stderr == "Run this block as root.\nNothing changed.\n"
    assert not box.keys.parent.exists()


def test_missing_receiver_changes_nothing(box, tmp_path):
    """A working line is never replaced by one that cannot run."""
    path = tmp_path / "re ceive"
    r = box.run(make(receiver=f"'{path}' --x"))
    assert r.returncode == 1 and f"not executable): {path}" in r.stderr and not box.keys.parent.exists()
    path.write_text("")
    path.chmod(0o755)
    assert box.run(make(receiver=f"'{path}' --x")).returncode == 0


@pytest.mark.parametrize(("receiver", "path"), [
    ("/x", "/x"), ("'/a b/x' --env-file /y", "/a b/x"), ("env A=1 /x", None), ("it's", None), ("$HOME/x", None),
    ("/x;y", None), ("/x$HOME", None), ("/x*", None)])
def test_path_of_the_command(receiver, path):
    assert sshsetup._path(receiver) == path


def test_other_user_runs_as_that_user(tmp_path):
    box = Box(tmp_path, "deploy")
    assert box.run(make(user="deploy")).returncode == 0
    assert box.su_log.read_text() == "-s /bin/sh deploy\n" and box.keys.read_text() == LINE + "\n"


@pytest.mark.parametrize("value", [None, "", "192.0.2.10>", "*", 'x",no-pty,from="*', "192.0.2.10 "])
def test_placeholder_changes_nothing_until_replaced(box, value):
    text = make(source=None)
    if value is not None:
        text = text.replace("<address ProxyKeep comes from>", value)
    r = box.run(text)
    assert r.returncode == 1 and "Enter the address" in r.stderr and not box.keys.parent.exists()


def test_address_entered_in_the_block(box):
    text = make(source=None).replace("<address ProxyKeep comes from>", "192.0.2.10,2001:db8::/32")
    assert box.run(text).returncode == 0
    assert box.keys.read_text() == LINE.replace("192.0.2.10", "192.0.2.10,2001:db8::/32") + "\n"


@pytest.mark.parametrize("lang", ["en", "de"])
def test_placeholder_of_every_language_stops(box, lang):
    from proxykeep.web.i18n import Translator
    text = sshsetup.block("root", RECEIVER, PUBLIC, None, Translator().t(lang, "targets.key.sender"))
    assert "Enter the address" in box.run(text).stderr and not box.keys.parent.exists()


def test_fingerprints_come_first(box):
    """Also where the block stops: they are needed to confirm the host key."""
    box.stub("ssh-keygen", 'echo "fp of $2"')
    out = box.run(make(source=None)).stdout
    assert out.count("fp of /etc/ssh/ssh_host_") == len([n for n in os.listdir("/etc/ssh") if re.fullmatch(
        r"ssh_host_.*_key\.pub", n)]) if os.path.isdir("/etc/ssh") else out == ""


@pytest.mark.parametrize(("user", "receiver"), [("root", "/x\nPROXYKEEP\ntouch /tmp/pk-no"), ("root", '/x" a="'),
                                                ("root", ""), ("a\nPROXYKEEP\nid", "/x"), ("-x", "/x")])
def test_no_block_for_values_the_forms_refuse(user, receiver):
    """As after a change of the database by hand."""
    assert make(user=user, receiver=receiver) is None


def test_an_error_does_not_end_the_session(box):
    r = box.run(make(source=None) + "echo still here\n")
    assert r.stdout.endswith("still here\n") and r.returncode == 0


@pytest.mark.parametrize("command", ["/bin/true --env-file '/etc/x y'", "/bin/true $(touch /tmp/pk-no) `id` $HOME",
                                     "/bin/true !! !1 %s {user} ; # ~ <a> & |", "it's", "PROXYKEEP"])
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
                                   "::ffff:192.0.2.1", "fe80::1%eth0"])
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
    assert 'name="receiver" value="/usr/local/sbin/proxykeep-receive"' in page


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


def test_source_on_the_connection_page_and_in_check(site, tmp_path, capsys):
    from proxykeep import cli
    assert re.search(r"<dd[^>]*>192\.0\.2\.10 <span[^>]*>\(SSH_SOURCE\)", site(SSH_SOURCE="192.0.2.10").get(
        "/connection").text)
    base = {"DATA_DIR": str(tmp_path), "DNS_PROVIDER": "none", "SSH_KEY_FILE": str(tmp_path / "ssh_key")}
    assert cli.cmd_check(config.load({**base, "SSH_SOURCE": "192.0.2.10"}), None) == 0
    assert re.search(r"INFO +ssh +source +192\.0\.2\.10\n", capsys.readouterr().out)
    assert cli.cmd_check(config.load(base), None) == 0
    assert "SSH_SOURCE is not set" in capsys.readouterr().out


def test_upgrade_keeps_targets(engine, monkeypatch):
    """A target from before the update has no receiving command."""
    from sqlalchemy import text

    from proxykeep.db import migrate
    every = migrate.available
    monkeypatch.setattr(migrate, "available", lambda d: every(d)[:6])
    migrate.migrate(engine)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO ssh_target (name, host, port, username, host_key, push_default, created_at, "
                          "updated_at) VALUES ('old', '198.51.100.45', 22, 'root', :k, 1, :t, :t)"),
                     {"k": HOST_LINE, "t": "2026-12-01 00:00:00"})
    monkeypatch.setattr(migrate, "available", every)
    assert 7 in migrate.migrate(engine)
    with engine.connect() as conn:
        [row] = sshtargets.all_rows(conn)
    assert (row.name, row.receiver) == ("old", None)


# --- installing the receiver -----------------------------------------------------------------------

def test_checksum_is_the_one_of_the_file():
    data = (Path(__file__).parent.parent / "proxykeep" / "target" / "proxykeep-receive").read_bytes()
    assert hashlib.sha256(data).hexdigest() == sshsetup.RECEIVER_SHA256, "update RECEIVER_SHA256 in sshsetup.py"


@pytest.mark.parametrize(("version", "tag"), [("0.3.0", "v0.3.0"), ("0.3.0rc1", "v0.3.0-rc.1"),
                                               ("1.0.0rc12", "v1.0.0-rc.12")])
def test_release_tag(version, tag):
    assert sshsetup.release_tag(version) == tag


@pytest.mark.parametrize("what", ["good", "changed", "no download", "not root"])
def test_install_block(box, tmp_path, what):
    """Run with another place and a stand-in for curl."""
    source = Path(__file__).parent.parent / "proxykeep" / "target" / "proxykeep-receive"
    place, conf = tmp_path / "sbin" / "receive", tmp_path / "receive.conf"
    place.parent.mkdir()
    place.write_text("old")
    box.stub("curl", {"good": f'cp {source} "$3"', "changed": f'{{ cat {source}; echo; }} > "$3"',
                      "no download": "exit 22",
                      "not root": f'cp {source} "$3"'}[what] + f'; echo "$4" > {tmp_path}/url')
    text = sshsetup.install_block(f"{sshsetup.DEFAULT_RECEIVER} --x")
    text = text.replace(sshsetup.DEFAULT_RECEIVER, str(place)).replace(
        "/etc/proxykeep-receive.conf ]", f"{conf} ]").replace("--init", f"--config {conf} --init")
    if what == "not root":
        box.stub("id", "echo 1000")
    r = box.run(text)
    assert os.listdir(place.parent) == ["receive"]
    if what != "good":
        assert r.returncode != 0 and r.stderr.endswith("Nothing changed.\n")
        assert place.read_text() == "old" and not conf.exists()
        return
    assert (r.returncode, r.stderr) == (0, "") and place.read_bytes() == source.read_bytes() and mode(place) == 0o755
    assert (tmp_path / "url").read_text() == sshsetup.RECEIVER_URL.format(tag=sshsetup.release_tag()) + "\n"
    conf.write_text("mine")
    assert box.run(text).returncode == 0 and conf.read_text() == "mine"               # an update keeps the settings


def test_install_block_only_for_the_generic_receiver(site):
    c = site(SSH_SOURCE="192.0.2.10")
    r = c.post("/targets/new", data=form(c, receiver=sshsetup.DEFAULT_RECEIVER))
    assert 'id="install-block"' in r.text and sshsetup.RECEIVER_SHA256 in r.text
    c.post("/targets/new", data=form(c, host_key=HOST_LINE, receiver=sshsetup.DEFAULT_RECEIVER))
    c.post("/targets/new", data=form(c, host_key=HOST_LINE, name="other", receiver="/opt/r"))
    got = {r.name: 'id="install-block"' in c.get(f"/targets/{r.id}").text for r in rows(c)}
    assert got == {"ck": True, "other": False}
