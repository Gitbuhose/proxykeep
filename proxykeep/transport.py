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
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

from proxykeep.config import ConfigError, Settings


@dataclass(frozen=True)
class TlsInfo:
    subject: str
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
    now = now or datetime.now(UTC)
    not_after = leaf.not_valid_after_utc
    return TlsInfo(leaf.subject.rfc4514_string(), not_after, not_after <= now)


def is_local(host: str | None) -> bool:
    """Loopback, or a name without a dot (a Docker service or container name): traffic to it
    stays on the host. Everything else may cross a network."""
    if not host:
        return False
    host = host.strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return "." not in host


@dataclass(frozen=True)
class Hint:
    key: str          # translation key finding.<key>
    params: dict


def hints(settings: Settings) -> list[Hint]:
    """Connections that carry passwords or keys without protection."""
    out: list[Hint] = []
    if not settings.tls_enabled and settings.cookie_secure != "true":
        out.append(Hint("transport_self_plain", {}))
    targets = [("npm", settings.npm_url, settings.npm_tls_verify)]
    if settings.dns_provider == "adguard":
        targets.append(("adguard", settings.adguard_url, settings.adguard_tls_verify))
    for name, url, verify in targets:
        if not url:
            continue
        parts = urlsplit(url)
        if parts.scheme == "http" and not is_local(parts.hostname):
            out.append(Hint(f"transport_{name}_plain", {"host": parts.hostname}))
        elif parts.scheme == "https" and not verify:
            out.append(Hint(f"transport_{name}_noverify", {"host": parts.hostname}))
    return out


LOG_TEXT = {
    "transport_self_plain": "ProxyKeep is served over plain HTTP: password, session and uploaded keys "
                            "cross the network in clear text (set TLS_CERT_FILE and TLS_KEY_FILE)",
    "transport_npm_plain": "NPM is reached over plain HTTP at %(host)s: its password and uploaded keys "
                           "cross the network in clear text (use a Docker network or https://)",
    "transport_npm_noverify": "NPM_TLS_VERIFY=false: the HTTPS connection to %(host)s is not checked",
    "transport_adguard_plain": "AdGuard is reached over plain HTTP at %(host)s: its password crosses the "
                               "network in clear text (use a Docker network or https://)",
    "transport_adguard_noverify": "ADGUARD_TLS_VERIFY=false: the HTTPS connection to %(host)s is not checked",
}
