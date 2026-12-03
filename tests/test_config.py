# SPDX-License-Identifier: GPL-3.0-or-later
import pytest

from proxykeep import config


def test_defaults():
    s = config.load({})
    assert s.database_url == "sqlite:////data/proxykeep.sqlite"
    assert s.db_migrate == "auto" and s.dns_provider == "adguard" and s.listen_port == 8080
    assert not s.npm_configured and not s.adguard_configured


def test_data_dir_moves_default_database(tmp_path):
    assert config.load({"DATA_DIR": str(tmp_path)}).database_url == f"sqlite:///{tmp_path}/proxykeep.sqlite"


def test_secret_from_file(tmp_path):
    f = tmp_path / "pw"
    f.write_text("s3cret-from-file\n")
    s = config.load({"NPM_PASSWORD_FILE": str(f), "NPM_URL": "http://npm.example.org:81/api/", "NPM_USER": "u"})
    assert s.npm_password == "s3cret-from-file"
    assert s.npm_url == "http://npm.example.org:81"
    assert s.npm_configured


def test_empty_secret_file_means_not_set(tmp_path):
    f = tmp_path / "pw"
    f.write_text("\n")
    assert config.load({"ADGUARD_PASSWORD_FILE": str(f)}).adguard_password is None


def test_secret_twice_is_an_error(tmp_path):
    f = tmp_path / "pw"
    f.write_text("a")
    with pytest.raises(config.ConfigError, match="not both"):
        config.load({"NPM_PASSWORD": "b", "NPM_PASSWORD_FILE": str(f)})


@pytest.mark.parametrize("env", [
    {"NPM_PASSWORD_FILE": "/does/not/exist"},
    {"NPM_URL": "ftp://npm.example.org"},
    {"NPM_URL": "http://user:pw@npm.example.org"},
    {"ADGUARD_URL": "http://dns.example.org/?x=1"},
    {"DB_MIGRATE": "sometimes"},
    {"DNS_PROVIDER": "bind"},
    {"DOMAINS": "example.org, not a domain"},
    {"REWRITE_TARGET": "-bad-"},
    {"TZ": "Mars/Olympus"},
    {"APP_SECRET": "short"},
    {"ADMIN_USER": "with space"},
    {"LISTEN_PORT": "70000"},
    {"NPM_TLS_VERIFY": "maybe"},
])
def test_invalid(env):
    with pytest.raises(config.ConfigError):
        config.load(env)


def test_domains_and_rewrite_target():
    s = config.load({"DOMAINS": "Example.org., example.net"})
    assert s.domains == ("example.org", "example.net")
    assert s.rewrite_target == "npm.example.org"
    assert config.load({"DOMAINS": "example.org", "REWRITE_TARGET": "proxy.example.org"}).rewrite_target == \
        "proxy.example.org"


def test_repr_hides_secrets():
    s = config.load({"NPM_PASSWORD": "hidden-value-1", "APP_SECRET": "a" * 40, "ADGUARD_PASSWORD": "hidden-value-2",
                     "DATABASE_URL": "mysql+pymysql://u:hidden-value-3@db.example.org/pk"})
    text = repr(s)
    assert "hidden-value" not in text and "a" * 40 not in text


def test_adguard_needs_provider():
    env = {"ADGUARD_URL": "http://dns.example.org", "ADGUARD_USER": "u", "ADGUARD_PASSWORD": "p"}
    assert config.load(env).adguard_configured
    assert not config.load({**env, "DNS_PROVIDER": "none"}).adguard_configured
