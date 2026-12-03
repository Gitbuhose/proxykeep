# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/private.py: redaction of site values and the commit check."""

import os
import subprocess
import sys

import pytest

import private

TABLE = {"realname.example": "example.org", "Müllerhaus": "Musterhaus"}


def test_case_variants_are_replaced():
    r = private.Redactor(TABLE)
    assert r.apply("REALNAME.EXAMPLE, realname.example, Müllerhaus, MÜLLERHAUS") == \
        "EXAMPLE.ORG, example.org, Musterhaus, MUSTERHAUS"


def test_findings_name_placeholders_not_values():
    r = private.Redactor(TABLE)
    lan = "192.168." + "1.5"                     # built at run time so the commit check passes
    found = r.findings(f"host app.realname.example at {lan}, doc 192.0.2.24")
    assert "real value of example.org" in found
    assert f"private IPv4 address {lan}" in found
    assert not any("realname" in f for f in found)
    assert r.findings("192.0.2.59, 198.51.100.7, 203.0.113.1 and 10.0.0.300.1") == []


# built at run time so the commit check passes on this file
@pytest.mark.parametrize("first,rest", [("10", "1.2.3"), ("172", "16.0.1"), ("172", "31.255.255"), ("192", "168.0.1")])
def test_private_ranges(first, rest):
    assert private.Redactor({}).findings(f"x {first}.{rest} y")


@pytest.mark.parametrize("ip", ["172.15.0.1", "172.32.0.1", "11.0.0.1"])
def test_public_ranges_pass(ip):
    assert private.Redactor({}).findings(f"x {ip} y") == []


def test_load_refuses_readable_file(tmp_path):
    p = tmp_path / "private.toml"
    p.write_text('[replace]\n"realname.example" = "example.org"\n')
    p.chmod(0o644)
    with pytest.raises(private.PrivateError):
        private.load(str(p))
    p.chmod(0o600)
    assert private.load(str(p)) == {"realname.example": "example.org"}


@pytest.mark.parametrize("body", ['"abc" = "x"', '"Example.org" = "example.org"'])
def test_load_refuses_bad_values(tmp_path, body):
    p = tmp_path / "private.toml"
    p.write_text(f"[replace]\n{body}\n")
    p.chmod(0o600)
    with pytest.raises(private.PrivateError):
        private.load(str(p))


def test_filter_replaces_values_in_piped_text(tmp_path):
    cfg = tmp_path / ".config" / "proxykeep"
    cfg.mkdir(parents=True)
    p = cfg / "private.toml"
    p.write_text('[replace]\n"realname.example" = "example.org"\n')
    p.chmod(0o600)
    out = subprocess.run([sys.executable, private.__file__, "filter"], input="host realname.example\nplain\n",
                         capture_output=True, text=True, env={"HOME": str(tmp_path), "PATH": os.environ["PATH"]})
    assert out.returncode == 0 and out.stdout == "host example.org\nplain\n"


def test_hooks_refuse_value_and_ip(tmp_path):
    """The counter-check from the working rules, in a throw-away repository."""
    home = tmp_path / "home"
    cfg = home / ".config" / "proxykeep"
    cfg.mkdir(parents=True)
    (cfg / "private.toml").write_text('[replace]\n"realname.example" = "example.org"\n')
    (cfg / "private.toml").chmod(0o600)
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / "tools" / "private.py").write_text(open(private.__file__).read())
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}

    def git(*args, check=True):
        return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=repo, env=env,
                              capture_output=True, text=True, check=check)

    git("init", "-q")
    subprocess.run([sys.executable, "tools/private.py", "install-hooks"], cwd=repo, env=env, check=True,
                   capture_output=True)
    (repo / "a.txt").write_text("server app.realname.example\n")
    git("add", "a.txt")
    assert git("commit", "-q", "-m", "value in file", check=False).returncode != 0
    (repo / "a.txt").write_text("harmless\n")
    git("add", "a.txt")
    lan = "192.168." + "7.7"
    assert git("commit", "-q", "-m", f"server at {lan}", check=False).returncode != 0
    assert git("commit", "-q", "-m", "harmless change", check=False).returncode == 0
