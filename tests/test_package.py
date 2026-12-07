# SPDX-License-Identifier: GPL-3.0-or-later
"""Repository hygiene: licence headers, translations complete, no inline script or style,
package data present, CLI basics."""

import json
import os
import re
import subprocess
import sys
from importlib import resources

import pytest

from proxykeep import __version__
from proxykeep.web.i18n import Translator, pick_lang

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES = resources.files("proxykeep.web") / "templates"


def _py_files():
    for top in ("proxykeep", "tools", "tests", "tests_live"):
        for dirpath, _dirs, files in os.walk(os.path.join(ROOT, top)):
            for f in files:
                if f.endswith(".py"):
                    yield os.path.join(dirpath, f)


def test_spdx_header_in_every_python_file():
    missing = [p for p in _py_files() if not open(p, encoding="utf-8").readline().startswith(
        "# SPDX-License-Identifier: GPL-3.0-or-later")]
    assert missing == []


def test_translations_have_the_same_keys():
    folder = resources.files("proxykeep.web") / "locales"
    en = json.loads((folder / "en.json").read_text())
    de = json.loads((folder / "de.json").read_text())
    assert set(en) == set(de)
    for k in en:
        assert set(re.findall(r"{(\w+)}", en[k])) == set(re.findall(r"{(\w+)}", de[k])), k


def test_every_key_used_in_templates_and_code_exists():
    en = json.loads((resources.files("proxykeep.web") / "locales" / "en.json").read_text())
    used = set()
    for entry in TEMPLATES.iterdir():
        used |= {k for k in re.findall(r"""t\(\s*'([a-z_.]+)'""", entry.read_text()) if not k.endswith(".")}
    for path in _py_files():
        if "/proxykeep/" in path:
            used |= set(re.findall(r'"((?:detail|err|error)\.[a-z_.]+)"', open(path).read()))
    assert used - set(en) == set()
    # dynamic keys: area.*, check.*, state.*, err.<kind>
    from proxykeep import providers
    kinds = [getattr(providers, n) for n in ("UNREACHABLE", "TIMEOUT", "TLS", "AUTH", "FORBIDDEN", "NOT_FOUND",
                                              "HTTP", "PROTOCOL", "TWO_FACTOR", "REDIRECT", "RATE_LIMITED")]
    for key in [f"err.{k}" for k in kinds] + [f"state.{s}" for s in ("ok", "warn", "fail", "unknown")]:
        assert key in en, key


def test_no_inline_script_or_style_in_templates():
    for entry in TEMPLATES.iterdir():
        html = entry.read_text()
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), entry.name
        assert "style=" not in html and "<style" not in html, entry.name
        assert not re.search(r"\son[a-z]+=", html), entry.name             # no onclick= etc.


def test_translator_and_language_choice():
    tr = Translator()
    assert tr.t("de", "login.title") == "Anmelden"
    assert tr.t("de", "missing.key") == "missing.key"
    assert tr.t("en", "detail.npm.version", version="2.17.1") == "Version 2.17.1 · {ms} ms"
    assert pick_lang(None, "fr-FR,de;q=0.8,en;q=0.5") == "de"
    assert pick_lang("en", "de") == "en"
    assert pick_lang("xx", None) == "en"


@pytest.mark.parametrize("rel", ["db/migrations/sqlite/0001_initial.sql", "db/migrations/mysql/0001_initial.sql",
                                 "web/templates/base.html", "web/locales/de.json", "web/static/logo.svg",
                                 "web/static/vendor/bootstrap-LICENSE.txt",
                                 "web/static/fonts/OFL-bricolage-grotesque.txt"])
def test_package_data_present(rel):
    assert (resources.files("proxykeep") / rel).is_file()


def test_cli_version_and_hash_password(tmp_path):
    out = subprocess.run([sys.executable, "-m", "proxykeep", "version"], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == __version__
    out = subprocess.run([sys.executable, "-m", "proxykeep", "hash-password"], input="a-good-long-password\n",
                         capture_output=True, text=True, check=True)
    from proxykeep.web import auth
    assert auth.verify_password("a-good-long-password", out.stdout.strip())


def test_cli_migrate_and_status(tmp_path):
    env = {**os.environ, "DATA_DIR": str(tmp_path)}
    run = lambda *a: subprocess.run([sys.executable, "-m", "proxykeep", *a], capture_output=True, text=True,  # noqa: E731
                                    env=env)
    assert run("db-status").returncode == 3
    assert run("migrate").returncode == 0
    r = run("db-status")
    from proxykeep.db import migrate
    n = migrate.latest("sqlite")
    assert r.returncode == 0 and f"schema version {n}; code knows {n}" in r.stdout
    r = subprocess.run([sys.executable, "-m", "proxykeep", "set-password", "--user", "admin"],
                       input="another-long-password\n", capture_output=True, text=True, env=env)
    assert r.returncode == 0 and "created" in r.stdout
    assert run("check").returncode == 0                       # nothing configured, nothing failed
    bad = subprocess.run([sys.executable, "-m", "proxykeep", "db-status"], capture_output=True, text=True,
                         env={**env, "DB_MIGRATE": "never"})
    assert bad.returncode == 2 and "configuration error" in bad.stderr
    # a hash mangled by Compose interpolation stops the start with a clear message, no traceback
    bad = subprocess.run([sys.executable, "-m", "proxykeep", "serve"], capture_output=True, text=True,
                         env={**env, "ADMIN_PASSWORD_HASH": "scrypt:32768:8:1-1-9_z"}, timeout=60)
    assert bad.returncode == 2 and "ADMIN_PASSWORD_HASH" in bad.stderr and "Traceback" not in bad.stderr


def test_cli_files_are_private(tmp_path):
    env = {**os.environ, "DATA_DIR": str(tmp_path)}
    subprocess.run([sys.executable, "-m", "proxykeep", "migrate"], capture_output=True, env=env, check=True)
    assert oct(os.stat(tmp_path / "proxykeep.sqlite").st_mode & 0o777) == "0o600"


def test_healthcheck_command_without_server():
    env = {**os.environ, "LISTEN_PORT": "1"}
    assert subprocess.run([sys.executable, "-m", "proxykeep", "healthcheck"], env=env).returncode == 1
    env["LISTEN_PORT"] = "x"
    assert subprocess.run([sys.executable, "-m", "proxykeep", "healthcheck"], env=env).returncode == 1


def test_dynamic_translation_keys_of_the_read_only_pages():
    """Keys built at run time (t('cat.' ~ c), finding.<key>, filters, statuses) exist."""
    en = json.loads((resources.files("proxykeep.web") / "locales" / "en.json").read_text())
    from proxykeep import dnscheck
    keys = [f"cat.{c}" for c in dnscheck.CATEGORIES] + [f"cat.{c}.help" for c in dnscheck.CATEGORIES]
    src = open(os.path.join(ROOT, "proxykeep", "inventory.py"), encoding="utf-8").read()
    findings = set(re.findall(r'Finding\("\w+", "([a-z_]+)"', src))
    findings |= {f"dns_{c}" for c, _lvl in re.findall(r'\("([a-z_]+)", "(danger|warn|info)"\)', src)}
    assert {"nginx_error", "dns_loop", "dns_disabled", "newer_cert"} <= findings
    keys += [f"finding.{k}" for k in findings]
    keys += [f"level.{lv}" for lv in ("danger", "warn", "info", "ok")]
    # lists the templates loop over: `{% for x in ['a', 'b'] %} ... t('prefix.' ~ x)`
    for entry in TEMPLATES.iterdir():
        html = entry.read_text()
        for var, items in re.findall(r"{%\s*for (\w+) in \[([^\]]*)\]\s*%}", html):
            for prefix in re.findall(rf"t\('([a-z_.]+\.)' ~ {var}\)", html):
                keys += [prefix + v for v in re.findall(r"'([a-z_]+)'", items)]
        for _flag, var, items in re.findall(r"{%\s*for (\w+), (\w+) in \[(.*?)\]\s*%}", html, re.S):
            for prefix in re.findall(rf"t\('([a-z_.]+\.)' ~ {var}( ~ '\.help')?\)", html):
                for v in re.findall(r"'([a-z0-9_]+)'\)", items):
                    keys.append(prefix[0] + v + prefix[1].replace(" ~ '", "").replace("'", ""))
    for status in ("in_use", "in_use_expired", "valid_unused", "expired_unused", "unreadable"):
        keys.append(f"certs.status.{status}")
    for chain in ("ok", "missing", "mismatch", "unreadable", "unknown"):
        keys.append(f"certs.chain.{chain}")
    missing = sorted(k for k in set(keys) if k not in en)
    assert missing == []
    assert any(k.startswith("hosts.filter.") for k in keys) and "hosts.opt.ssl.help" in keys
