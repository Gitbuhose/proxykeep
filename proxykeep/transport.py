# SPDX-License-Identifier: GPL-3.0-or-later
"""How ProxyKeep's own connections travel: its web interface, NPM and AdGuard.

Over plain HTTP the admin password, the session cookie and an uploaded private key cross the
network in clear text, from the browser to ProxyKeep and from ProxyKeep to NPM. ProxyKeep can
serve HTTPS itself (TLS_CERT_FILE / TLS_KEY_FILE); for NPM and AdGuard the best way is a Docker
network or loopback, where the traffic never leaves the host.

`check_tls_files` runs before the server starts; `hints` feeds the overview, the connection page
and the start-up log.
"""

from __future__ import annotations

import ipaddress
import os
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlsplit

from proxykeep.config import ConfigError, Settings

SOON_DAYS = 21     # own certificate: warn this long before it expires


@dataclass(frozen=True)
class TlsInfo:
    subject: str
    not_before: datetime
    not_after: datetime
    expired: bool


def check_tls_files(cert_file: str, key_file: str, now: datetime | None = None) -> TlsInfo:
    """The pair uvicorn will serve: readable, PEM, the key belongs to the first certificate,
    and the key has no password (uvicorn would ask for it on the terminal)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    def read(name: str, path: str) -> bytes:
        try:
            with open(path, "rb") as fh:
                return fh.read(1024 * 1024)
        except OSError as exc:
            raise ConfigError(f"{name}: cannot read {path} ({exc.strerror})") from None

    cert_pem, key_pem = read("TLS_CERT_FILE", cert_file), read("TLS_KEY_FILE", key_file)
    try:
        certs = x509.load_pem_x509_certificates(cert_pem)
    except ValueError:
        raise ConfigError("TLS_CERT_FILE holds no PEM certificate") from None
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except TypeError:
        raise ConfigError("TLS_KEY_FILE is protected by a password; give the key without one") from None
    except ValueError:
        raise ConfigError("TLS_KEY_FILE holds no readable PEM private key") from None
    finally:
        del key_pem
    pub = serialization.PublicFormat.SubjectPublicKeyInfo
    der = serialization.Encoding.DER
    leaf = certs[0]
    if key.public_key().public_bytes(der, pub) != leaf.public_key().public_bytes(der, pub):
        raise ConfigError("TLS_KEY_FILE does not belong to the first certificate in TLS_CERT_FILE")
    del key
    # exactly the loader uvicorn uses: a damaged second block in the chain passes cryptography
    # but makes ssl refuse the pair (measured), which would end the start with a traceback
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(cert_file, key_file)
    except ssl.SSLError as exc:
        raise ConfigError(f"TLS_CERT_FILE / TLS_KEY_FILE cannot be loaded for TLS ({exc.reason or 'invalid'})") \
            from None
    del context
    now = now or datetime.now(UTC)
    not_after = leaf.not_valid_after_utc
    return TlsInfo(leaf.subject.rfc4514_string(), leaf.not_valid_before_utc, not_after, not_after <= now)


def key_file_too_open(key_file: str) -> bool:
    """The key file is readable by others than its owner and group (the docs say 600)."""
    try:
        return bool(os.stat(key_file).st_mode & 0o004)
    except OSError:
        return False


def locality(host: str | None) -> str:
    """"loopback"; "container" for a name without a dot, assumed to be a container in the same
    Docker network (it may as well be a LAN device found through a search domain); "network"
    for everything else."""
    if not host:
        return "network"
    host = host.strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    try:
        return "loopback" if ipaddress.ip_address(host).is_loopback else "network"
    except ValueError:
        pass
    if "." in host or host.isdigit():         # 3232235777 is an IPv4 address to most resolvers
        return "network"
    return "container"


def is_local(host: str | None) -> bool:
    return locality(host) != "network"


@dataclass(frozen=True)
class Hint:
    level: str        # warn: unprotected; info: an assumption the admin should confirm
    key: str          # translation key finding.<key>
    params: dict


def hints(settings: Settings) -> list[Hint]:
    """Connections that carry passwords or keys without protection, and assumptions about them."""
    out: list[Hint] = []
    if not settings.tls_enabled and settings.cookie_secure != "true":
        out.append(Hint("warn", "transport_self_plain", {}))
    if settings.tls_enabled and settings.cookie_secure == "false":
        out.append(Hint("warn", "transport_cookie_insecure", {}))
    targets = [("npm", settings.npm_url, settings.npm_tls_verify)]
    if settings.dns_provider == "adguard":
        targets.append(("adguard", settings.adguard_url, settings.adguard_tls_verify))
    for name, url, verify in targets:
        if not url:
            continue
        parts = urlsplit(url)
        where = locality(parts.hostname)
        if parts.scheme == "http" and where == "network":
            out.append(Hint("warn", f"transport_{name}_plain", {"host": parts.hostname}))
        elif parts.scheme == "http" and where == "container":
            out.append(Hint("info", f"transport_{name}_container", {"host": parts.hostname}))
        elif parts.scheme == "https" and not verify:
            out.append(Hint("warn", f"transport_{name}_noverify", {"host": parts.hostname}))
    db = urlsplit(settings.database_url)
    if db.scheme.startswith("mysql") and db.hostname and locality(db.hostname) == "network" \
            and not mysql_tls_checked(db.query):
        out.append(Hint("warn", "transport_db_plain", {"host": db.hostname}))
    return out


def mysql_tls_checked(query: str) -> bool:
    """The MySQL URL asks for TLS with a CA to check against, and does not switch the check off
    (SQLAlchemy hands ssl_* to pymysql, measured for ssl_ca)."""
    params = {k.lower(): v.strip().lower() for k, v in parse_qsl(query, keep_blank_values=True)}
    if params.get("ssl_disabled") in ("1", "true", "yes") or params.get("ssl_check_hostname") in ("0", "false", "no"):
        return False
    return bool(params.get("ssl_ca") or params.get("ssl_capath"))


def certificate_hint(info: TlsInfo | None, now: datetime | None = None) -> Hint | None:
    """The own certificate: expired, not yet valid, or expiring within SOON_DAYS."""
    if info is None:
        return None
    now = now or datetime.now(UTC)
    if info.not_after <= now:
        return Hint("danger", "tls_cert_expired", {"date": info.not_after.strftime("%Y-%m-%d")})
    if info.not_before > now:
        return Hint("warn", "tls_cert_not_yet_valid", {"date": info.not_before.strftime("%Y-%m-%d")})
    days = int((info.not_after - now).total_seconds() // 86400)
    if days < SOON_DAYS:
        return Hint("warn", "tls_cert_expires_soon", {"days": days, "date": info.not_after.strftime("%Y-%m-%d")})
    return None


LOG_TEXT = {
    "transport_self_plain": "ProxyKeep is served over plain HTTP: password, session and uploaded keys "
                            "cross the network in clear text (set TLS_CERT_FILE and TLS_KEY_FILE)",
    "transport_npm_plain": "NPM is reached over plain HTTP at %(host)s: its password and uploaded keys "
                           "cross the network in clear text (use a Docker network or https://)",
    "transport_npm_noverify": "NPM_TLS_VERIFY=false: the HTTPS connection to %(host)s is not checked",
    "transport_adguard_plain": "AdGuard is reached over plain HTTP at %(host)s: its password crosses the "
                               "network in clear text (use a Docker network or https://)",
    "transport_adguard_noverify": "ADGUARD_TLS_VERIFY=false: the HTTPS connection to %(host)s is not checked",
    "transport_npm_container": "NPM is reached over plain HTTP at %(host)s, assumed to be a container in the "
                               "same Docker network (if it is another machine, its password crosses the network)",
    "transport_adguard_container": "AdGuard is reached over plain HTTP at %(host)s, assumed to be a container in "
                                   "the same Docker network",
    "transport_db_plain": "MySQL at %(host)s is reached without TLS: the database password and the stored password "
                          "hash cross the network in clear text (add ssl_ca=... to DATABASE_URL)",
    "transport_cookie_insecure": "COOKIE_SECURE=false although ProxyKeep serves HTTPS: the session cookie may also "
                                 "be sent over plain HTTP",
    "tls_cert_expired": "the certificate in TLS_CERT_FILE expired on %(date)s: browsers will refuse it",
    "tls_cert_not_yet_valid": "the certificate in TLS_CERT_FILE is valid only from %(date)s",
    "tls_cert_expires_soon": "the certificate in TLS_CERT_FILE expires in %(days)s days (%(date)s): renew it "
                             "and restart ProxyKeep",
}
