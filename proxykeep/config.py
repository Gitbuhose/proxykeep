# SPDX-License-Identifier: GPL-3.0-or-later
"""Configuration from environment variables.

Every secret can also be given as a file: `NAME_FILE=/run/secrets/name` instead of
`NAME=value` (Docker secrets). Setting both is an error, so it is always clear which one
counts. An empty file counts as "not set" (compose.yaml mounts both password files, and
someone without AdGuard leaves that one empty). Values are never logged; `Settings.__repr__` hides them.
"""

from __future__ import annotations

import functools
import ipaddress
import os
import re
import ssl
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

SECRET_NAMES = ("NPM_PASSWORD", "ADGUARD_PASSWORD", "DATABASE_PASSWORD", "APP_SECRET", "ADMIN_PASSWORD_HASH",
                "ACME_KEY_SECRET", "ACME_EAB_KID", "ACME_EAB_HMAC", "IONOS_API_KEY")
DNS_PROVIDERS = ("adguard", "none")
ACME_DNS_PROVIDERS = ("ionos", "none")
DB_MIGRATE_MODES = ("auto", "off")
COOKIE_SECURE_MODES = ("auto", "true", "false")
HOST_RE = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,253}")
EAB_KID_RE = re.compile(r"[\x21-\x7e]{1,255}")              # RFC 8555, 7.3.4: an ASCII string
API_KEY_RE = re.compile(r"[\x21-\x7e]{1,500}")            # goes into a header
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")


class ConfigError(ValueError):
    pass


def _secret(env: Mapping[str, str], name: str) -> str | None:
    direct = env.get(name)
    path = env.get(f"{name}_FILE")
    if direct and path:
        raise ConfigError(f"set either {name} or {name}_FILE, not both")
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                value = fh.read().rstrip("\r\n")
        except OSError as exc:
            raise ConfigError(f"{name}_FILE: cannot read {path} ({exc.strerror})") from None
        except UnicodeDecodeError:
            raise ConfigError(f"{name}_FILE: {path} is not text (UTF-8)") from None
        return value or None
    return direct or None


def _url(env: Mapping[str, str], name: str, strip_suffix: str) -> str | None:
    raw = (env.get(name) or "").strip()
    if not raw:
        return None
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(f"{name} must be an http:// or https:// URL")
    if parts.username or parts.password:
        raise ConfigError(f"{name} must not contain credentials; use the user and password variables")
    if parts.query or parts.fragment:
        raise ConfigError(f"{name} must not contain a query or fragment")
    base = raw.rstrip("/")
    if base.endswith(strip_suffix):          # accept ".../api" and ".../control" as well
        base = base[: -len(strip_suffix)].rstrip("/")
    return base


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = (env.get(name) or "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be true or false")


def _choice(env: Mapping[str, str], name: str, choices: tuple[str, ...], default: str) -> str:
    raw = (env.get(name) or default).strip().lower()
    if raw not in choices:
        raise ConfigError(f"{name} must be one of: {', '.join(choices)}")
    return raw


def _probe(env: Mapping[str, str]) -> str:
    """NPM_TLS_PROBE: empty (host of NPM_URL, port 443), `off`, or host:port."""
    raw = (env.get("NPM_TLS_PROBE") or "").strip().lower()
    if raw in ("", "off"):
        return raw
    host, sep, port = raw.rpartition(":")
    host = host.strip("[]")
    if not sep or not host or not port.isdigit() or not 1 <= int(port) <= 65535 or "/" in host or "@" in host:
        raise ConfigError("NPM_TLS_PROBE must be host:port (e.g. npm:443) or off")
    return f"{host}:{int(port)}"


AGENT_ADDRESS_RE = re.compile(r"(?:[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9_])?|\[[0-9A-Fa-f:.]{2,45}\])"
                              r"(?::([1-9][0-9]{0,4}))?")


def agent_address_ok(text: str) -> bool:
    match = AGENT_ADDRESS_RE.fullmatch(text)
    return bool(match) and int(match.group(1) or 1) <= 65535 and (
        not text.startswith("[") or _is_ip(text[1:text.index("]")]))


def _source(env: Mapping[str, str]) -> str | None:
    """SSH_SOURCE: the address (or addresses and networks, comma-separated) ProxyKeep
    connects from, as an SSH target sees it; goes into `from="..."` as it is. Addresses
    only: sshd compares names with the reverse lookup, which it does not do by default."""
    out = []
    for part in (env.get("SSH_SOURCE") or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            net = ipaddress.ip_network(part)        # host bits behind a prefix are an error for sshd too
            if "%" in part or getattr(net.network_address, "ipv4_mapped", None):
                raise ValueError                    # a zone, or a form sshd never compares with
        except ValueError:
            raise ConfigError(f"SSH_SOURCE: {part!r} is no IP address or network") from None
        out.append(str(net) if "/" in part else str(net.network_address))
    return ",".join(out) or None


def _acme_directory(env: Mapping[str, str]) -> str | None:
    """ACME_DIRECTORY: the CA's directory URL, exactly as the CA names it. HTTPS only: over
    plain HTTP anybody on the way could hand out URLs and certificates of their own."""
    raw = (env.get("ACME_DIRECTORY") or "").strip()
    if not raw:
        return None
    try:
        parts = urlsplit(raw)
        ok = parts.scheme == "https" and bool(parts.hostname) and parts.port != 0
    except ValueError:
        ok = False
    if not ok or not raw.isascii() or not raw.isprintable() or " " in raw or len(raw) > 1000:
        raise ConfigError("ACME_DIRECTORY must be an https:// URL")
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise ConfigError("ACME_DIRECTORY must not contain credentials or a fragment")
    return raw


def _acme_names(env: Mapping[str, str]) -> tuple[str, ...]:
    """ACME_NAMES: the names of the certificate, in the order given (the first one becomes its
    common name)."""
    names = tuple(n.strip().lower().rstrip(".") for n in (env.get("ACME_NAMES") or "").split(",") if n.strip())
    for n in names:
        if not DOMAIN_RE.fullmatch(n.removeprefix("*.")):
            raise ConfigError(f"ACME_NAMES: {n!r} is not a domain name (a leading *. is allowed)")
        if len("_acme-challenge." + n.removeprefix("*.")) > 253:
            raise ConfigError(f"ACME_NAMES: {n!r} is too long for its TXT record")
    if len(set(names)) != len(names) or len(names) > 100:
        raise ConfigError("ACME_NAMES: at most 100 names, each once")
    return names


def _int(env: Mapping[str, str], name: str, default: int, lo: int, hi: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number") from None
    if not lo <= value <= hi:
        raise ConfigError(f"{name} must be between {lo} and {hi}")
    return value


@dataclass(frozen=True)
class Settings:
    data_dir: str = "/data"
    database_url: str = field(default="sqlite:////data/proxykeep.sqlite", repr=False)   # may hold a password
    database_password: str | None = field(default=None, repr=False)
    db_migrate: str = "auto"

    npm_url: str | None = None
    npm_user: str | None = None
    npm_password: str | None = field(default=None, repr=False)
    npm_tls_verify: bool = True
    npm_tls_probe: str = ""            # "" = host of NPM_URL on 443, "off", or host:port
    extra_ca_file: str | None = None   # own CA(s) for the chain check before a switch

    dns_provider: str = "adguard"
    adguard_url: str | None = None
    adguard_user: str | None = None
    adguard_password: str | None = field(default=None, repr=False)
    adguard_tls_verify: bool = True

    domains: tuple[str, ...] = ()
    rewrite_target: str | None = None

    app_secret: str | None = field(default=None, repr=False)
    admin_user: str = "admin"
    admin_password_hash: str | None = field(default=None, repr=False)
    cookie_secure: str = "auto"
    session_idle_hours: int = 12
    session_max_days: int = 7

    listen_host: str = "0.0.0.0"   # noqa: S104 - the container is reached on its own port
    listen_port: int = 8080
    allowed_hosts: tuple[str, ...] = ()   # Host header names ProxyKeep answers to (empty: any)
    tls_cert_file: str | None = None   # serve HTTPS: certificate (chain) and its key, as files
    tls_key_file: str | None = None
    ssh_key_file: str | None = None    # stage 3b: client key for SSH targets (path, read when needed)
    agent_address: str | None = None   # stage 3d: how targets reach ProxyKeep, host or host:port (None: as the browser)
    ssh_source: str | None = None      # stage 3c: where ProxyKeep comes from, for `from=` in the setup block
    agent_port: int = 8439             # stage 3d: where agents fetch their certificate (own HTTPS); 0: off
    acme_directory: str | None = None  # stage 4: directory URL of the ACME CA; empty: ACME is off
    acme_email: str | None = None      # contact of the ACME account (optional)
    acme_eab_kid: str | None = field(default=None, repr=False)      # external account binding, for
    acme_eab_hmac: str | None = field(default=None, repr=False)     # the registration only
    acme_key_secret: str | None = field(default=None, repr=False)   # encrypts the keys under /data/acme
    acme_dns_provider: str = "none"    # who serves the public zone, for the TXT records of an order
    ionos_api_key: str | None = field(default=None, repr=False)     # "prefix.secret"
    acme_names: tuple[str, ...] = ()   # stage 4c: what the certificate must cover, wildcards allowed
    acme_renew_days: int = 20          # order by itself this long before the main certificate ends; 0: never
    acme_rollout: bool = False         # stage 4d: put the new certificate into NPM and switch by itself
    acme_dns_wait: int = 120           # seconds between setting the TXT records and telling the CA to look
    tz: str = "UTC"

    @property
    def acme_configured(self) -> bool:
        """Both the CA and the secret for the keys: without the secret stage 4 stays off."""
        return bool(self.acme_directory and self.acme_key_secret)

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert_file and self.tls_key_file)

    @property
    def npm_verify(self) -> bool | ssl.SSLContext:
        """For httpx: no check, or the system CAs plus EXTRA_CA_FILE."""
        return verify_context(self.extra_ca_file) if self.npm_tls_verify else False

    @property
    def adguard_verify(self) -> bool | ssl.SSLContext:
        return verify_context(self.extra_ca_file) if self.adguard_tls_verify else False

    @property
    def npm_configured(self) -> bool:
        return bool(self.npm_url and self.npm_user and self.npm_password)

    @property
    def probe_target(self) -> tuple[str, int] | None:
        """Where the TLS probe connects, or None when it is switched off."""
        if self.npm_tls_probe == "off":
            return None
        if self.npm_tls_probe:
            host, _, port = self.npm_tls_probe.rpartition(":")
            return host, int(port)
        host = urlsplit(self.npm_url).hostname if self.npm_url else None
        return (host, 443) if host else None

    @property
    def adguard_configured(self) -> bool:
        return self.dns_provider == "adguard" and bool(self.adguard_url and self.adguard_user
                                                       and self.adguard_password)


@functools.lru_cache(maxsize=4)
def verify_context(extra_ca_file: str | None) -> ssl.SSLContext:
    """A context trusting the system CAs – the same store the chain check uses – plus the
    certificates of EXTRA_CA_FILE. Always an own context: httpx's default (`verify=True`)
    would be certifi's bundle, so an own CA in the system store would pass the chain check
    but fail HTTPS to NPM (measured). An unreadable file leaves the system CAs only: a
    server with an own CA then fails the check, which is the safe side (the chain check
    logs why)."""
    context = ssl.create_default_context()
    if extra_ca_file:
        try:
            context.load_verify_locations(cafile=extra_ca_file)
        except (OSError, ssl.SSLError):
            pass
    return context


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def load(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env
    data_dir = (env.get("DATA_DIR") or "/data").rstrip("/") or "/"
    database_url = (env.get("DATABASE_URL") or "").strip() or f"sqlite:///{data_dir}/proxykeep.sqlite"

    domains = tuple(d.strip().lower().rstrip(".") for d in (env.get("DOMAINS") or "").split(",") if d.strip())
    for d in domains:
        if not DOMAIN_RE.match(d):
            raise ConfigError(f"DOMAINS: {d!r} is not a valid domain name")
    target = (env.get("REWRITE_TARGET") or "").strip().lower().rstrip(".") or None
    if target is None and domains:
        target = f"npm.{domains[0]}"
    if target is not None and not DOMAIN_RE.match(target):
        raise ConfigError("REWRITE_TARGET is not a valid host name")

    admin_user = (env.get("ADMIN_USER") or "admin").strip()
    if not USER_RE.match(admin_user):
        raise ConfigError("ADMIN_USER may contain letters, digits and . _ @ - (at most 64)")

    tz = (env.get("TZ") or "UTC").strip()
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(tz)
    except Exception:
        raise ConfigError(f"TZ: unknown time zone {tz!r}") from None

    allowed_hosts = tuple(h.strip().lower().strip("[]") for h in (env.get("ALLOWED_HOSTS") or "").split(",")
                          if h.strip())
    for h in allowed_hosts:
        if not (HOST_RE.match(h) or _is_ip(h)):
            raise ConfigError(f"ALLOWED_HOSTS: {h!r} is no host name or address (a leading *. is allowed)")

    tls_cert = (env.get("TLS_CERT_FILE") or "").strip() or None
    tls_key = (env.get("TLS_KEY_FILE") or "").strip() or None
    if bool(tls_cert) != bool(tls_key):
        raise ConfigError("set both TLS_CERT_FILE and TLS_KEY_FILE, or neither")

    listen_port = _int(env, "LISTEN_PORT", 8080, 1, 65535)
    # an installation that listens on the agents' default port itself goes on without them
    agent_port = _int(env, "AGENT_PORT", 8439 if listen_port != 8439 else 0, 0, 65535)
    if agent_port == listen_port:
        raise ConfigError("AGENT_PORT must not be the same as LISTEN_PORT")
    agent_address = (env.get("AGENT_ADDRESS") or "").strip() or None
    if agent_address is not None and not agent_address_ok(agent_address):
        raise ConfigError("AGENT_ADDRESS must be a host name or address, with a port if it is not AGENT_PORT "
                          "(192.0.2.10 or proxykeep.example.org:8439; IPv6 in brackets)")

    app_secret = _secret(env, "APP_SECRET")
    if app_secret is not None and len(app_secret) < 32:
        raise ConfigError("APP_SECRET must be at least 32 characters long")

    acme_email = (env.get("ACME_EMAIL") or "").strip() or None
    if acme_email is not None and not EMAIL_RE.fullmatch(acme_email):
        raise ConfigError("ACME_EMAIL is not a valid e-mail address")
    acme_key_secret = _secret(env, "ACME_KEY_SECRET")
    if acme_key_secret is not None and (len(acme_key_secret.strip()) < 32 or not acme_key_secret.isprintable()):
        raise ConfigError("ACME_KEY_SECRET must be at least 32 printable characters long")
    if acme_key_secret is not None and acme_key_secret == app_secret:
        raise ConfigError("ACME_KEY_SECRET must not be the same as APP_SECRET")
    secret_file = env.get("ACME_KEY_SECRET_FILE")
    if secret_file and Path(os.path.realpath(secret_file)).is_relative_to(os.path.realpath(data_dir)):
        raise ConfigError("ACME_KEY_SECRET_FILE must not lie under DATA_DIR: whoever gets a copy of that folder "
                          "would have the keys and what opens them")
    eab_kid, eab_hmac = _secret(env, "ACME_EAB_KID"), _secret(env, "ACME_EAB_HMAC")
    if bool(eab_kid) != bool(eab_hmac):
        raise ConfigError("set both ACME_EAB_KID and ACME_EAB_HMAC, or neither")
    if eab_kid is not None:
        from proxykeep.acme.jws import mac_key
        if not EAB_KID_RE.fullmatch(eab_kid):
            raise ConfigError("ACME_EAB_KID may contain printable ASCII characters only")
        if mac_key(eab_hmac) is None:
            raise ConfigError("ACME_EAB_HMAC is not a base64url key as the CA shows it")

    acme_rollout = _choice(env, "ACME_ROLLOUT", ("click", "auto"), "click") == "auto"
    renew_days = _int(env, "ACME_RENEW_DAYS", 20, 0, 365)
    if acme_rollout and not renew_days:
        raise ConfigError("ACME_ROLLOUT=auto needs ACME_RENEW_DAYS above 0")
    acme_dns = _choice(env, "ACME_DNS_PROVIDER", ACME_DNS_PROVIDERS, "none")
    ionos_api_key = _secret(env, "IONOS_API_KEY")
    if acme_dns == "ionos":
        if ionos_api_key is None:
            raise ConfigError("ACME_DNS_PROVIDER=ionos needs IONOS_API_KEY")
        prefix, _, rest = ionos_api_key.partition(".")
        if not API_KEY_RE.fullmatch(ionos_api_key) or not prefix or not rest:
            raise ConfigError("IONOS_API_KEY must be the public prefix and the secret with a dot between them")

    return Settings(
        data_dir=data_dir,
        database_url=database_url,
        database_password=_secret(env, "DATABASE_PASSWORD"),
        db_migrate=_choice(env, "DB_MIGRATE", DB_MIGRATE_MODES, "auto"),
        npm_url=_url(env, "NPM_URL", "/api"),
        npm_user=(env.get("NPM_USER") or "").strip() or None,
        npm_password=_secret(env, "NPM_PASSWORD"),
        npm_tls_verify=_bool(env, "NPM_TLS_VERIFY", True),
        npm_tls_probe=_probe(env),
        extra_ca_file=(env.get("EXTRA_CA_FILE") or "").strip() or None,
        dns_provider=_choice(env, "DNS_PROVIDER", DNS_PROVIDERS, "adguard"),
        adguard_url=_url(env, "ADGUARD_URL", "/control"),
        adguard_user=(env.get("ADGUARD_USER") or "").strip() or None,
        adguard_password=_secret(env, "ADGUARD_PASSWORD"),
        adguard_tls_verify=_bool(env, "ADGUARD_TLS_VERIFY", True),
        domains=domains,
        rewrite_target=target,
        app_secret=app_secret,
        admin_user=admin_user,
        admin_password_hash=_secret(env, "ADMIN_PASSWORD_HASH"),
        cookie_secure=_choice(env, "COOKIE_SECURE", COOKIE_SECURE_MODES, "auto"),
        session_idle_hours=_int(env, "SESSION_IDLE_HOURS", 12, 1, 24 * 7),
        session_max_days=_int(env, "SESSION_MAX_DAYS", 7, 1, 90),
        listen_host=(env.get("LISTEN_HOST") or "0.0.0.0").strip(),  # noqa: S104
        listen_port=listen_port,
        allowed_hosts=allowed_hosts,
        tls_cert_file=tls_cert,
        tls_key_file=tls_key,
        ssh_key_file=(env.get("SSH_KEY_FILE") or "").strip() or None,
        ssh_source=_source(env),
        agent_port=agent_port, agent_address=agent_address,
        acme_directory=_acme_directory(env),
        acme_email=acme_email,
        acme_eab_kid=eab_kid,
        acme_eab_hmac=eab_hmac,
        acme_key_secret=acme_key_secret,
        acme_dns_provider=acme_dns,
        ionos_api_key=ionos_api_key,
        acme_names=_acme_names(env),
        acme_renew_days=renew_days,
        acme_rollout=acme_rollout,
        acme_dns_wait=_int(env, "ACME_DNS_WAIT", 120, 10, 3600),
        tz=tz,
    )
