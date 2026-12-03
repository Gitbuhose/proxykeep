# SPDX-License-Identifier: GPL-3.0-or-later
"""Everything the read-only pages show, loaded live from NPM and the DNS provider.

Nothing is mirrored into the database. Each source fails on its own: if NPM is away the
DNS parts still load and the other way round; the error kinds are collected for the page.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx

from proxykeep import certs
from proxykeep.config import Settings
from proxykeep.dnscheck import Comparison
from proxykeep.providers import READ_TIMEOUT, ProviderError
from proxykeep.providers.dns import Rewrite
from proxykeep.providers.dns.adguard import AdGuard
from proxykeep.providers.npm import NpmCertificate, NpmClient, ProxyHost, TokenCache


@dataclass(frozen=True)
class CertView:
    npm: NpmCertificate
    info: certs.CertInfo | None
    chain: str                      # missing, ok, mismatch, unreadable
    chain_len: int
    hosts: int                      # proxy hosts using it
    status: str                     # in_use, in_use_expired, valid_unused, expired_unused, unreadable


@dataclass(frozen=True)
class HostView:
    host: ProxyHost
    cert: CertView | None
    cert_unknown: bool              # certificate_id set, but NPM did not list that certificate
    uncovered: tuple[str, ...]      # domains the certificate does not cover


@dataclass
class Inventory:
    npm_configured: bool
    dns_configured: bool
    errors: list[ProviderError] = field(default_factory=list)
    npm_ok: bool = False
    dns_ok: bool = False
    hosts: list[HostView] = field(default_factory=list)
    certs: dict[int, CertView] = field(default_factory=dict)
    main_cert_id: int | None = None
    rewrites: list[Rewrite] = field(default_factory=list)
    rewrites_enabled: bool | None = None

    @property
    def main_cert(self) -> CertView | None:
        return self.certs.get(self.main_cert_id) if self.main_cert_id is not None else None

    @property
    def proxy_hosts(self) -> list[ProxyHost]:
        return [h.host for h in self.hosts]


@dataclass(frozen=True)
class Finding:
    level: str                      # danger, warn, info, ok
    key: str                        # translation key finding.<key>
    params: dict
    link: str


def _status(info: certs.CertInfo | None, hosts: int, now: datetime) -> str:
    if info is None:
        return "unreadable"
    if hosts:
        return "in_use_expired" if info.expired(now) else "in_use"
    return "expired_unused" if info.expired(now) else "valid_unused"


def build(hosts: list[ProxyHost], npm_certs: list[NpmCertificate], now: datetime | None = None,
          ) -> tuple[list[HostView], dict[int, CertView], int | None]:
    now = now or datetime.now(UTC)
    usage: dict[int, int] = {}
    for h in hosts:
        if h.certificate_id:
            usage[h.certificate_id] = usage.get(h.certificate_id, 0) + 1
    views: dict[int, CertView] = {}
    for c in sorted(npm_certs, key=lambda c: c.id):
        info = certs.read(c.certificate_pem)
        chain, chain_len = certs.chain_state(c.certificate_pem, c.chain_pem)
        n = usage.get(c.id, 0)
        views[c.id] = CertView(c, info, chain, chain_len, n, _status(info, n, now))
    used = [v for v in views.values() if v.hosts]
    main = max(used, key=lambda v: (v.hosts, v.info.not_after if v.info else datetime.min.replace(tzinfo=UTC),
                                    v.npm.id)).npm.id if used else None
    host_views = []
    for h in sorted(hosts, key=lambda h: (h.domains[0] if h.domains else "", h.id)):
        cv = views.get(h.certificate_id) if h.certificate_id else None
        uncovered = tuple(d for d in h.domains if not cv.info.covers(d)) if cv and cv.info else ()
        host_views.append(HostView(h, cv, bool(h.certificate_id) and cv is None, uncovered))
    return host_views, views, main


def load(settings: Settings, *, tokens: TokenCache | None = None, npm_transport: httpx.BaseTransport | None = None,
         dns_transport: httpx.BaseTransport | None = None, with_dns: bool = True) -> Inventory:
    inv = Inventory(npm_configured=settings.npm_configured, dns_configured=settings.adguard_configured)
    if settings.npm_configured:
        try:
            with NpmClient(settings.npm_url, settings.npm_user, settings.npm_password,
                           verify=settings.npm_tls_verify, timeout=READ_TIMEOUT, transport=npm_transport,
                           tokens=tokens) as npm:
                npm_certs = npm.certificates()
                hosts = npm.proxy_hosts()
            inv.hosts, inv.certs, inv.main_cert_id = build(hosts, npm_certs)
            inv.npm_ok = True
        except ProviderError as exc:
            inv.errors.append(exc)
    if with_dns and settings.adguard_configured:
        try:
            with AdGuard(settings.adguard_url, settings.adguard_user, settings.adguard_password,
                         verify=settings.adguard_tls_verify, timeout=READ_TIMEOUT, transport=dns_transport) as ag:
                inv.rewrites = ag.list()
                inv.dns_ok = True
                try:
                    inv.rewrites_enabled = ag.rewrites_enabled()
                except ProviderError:
                    inv.rewrites_enabled = None      # the list counts; the switch is a detail
        except ProviderError as exc:
            inv.errors.append(exc)
    return inv


def findings(inv: Inventory, cmp: Comparison | None, now: datetime | None = None) -> list[Finding]:
    """What needs attention, most urgent first. Links point at the page (and filter) that
    shows the details."""
    now = now or datetime.now(UTC)
    out: list[Finding] = []
    if not inv.npm_configured:
        out.append(Finding("warn", "npm_not_configured", {}, "/connection"))
    if inv.rewrites_enabled is False:
        out.append(Finding("danger", "rewrites_off", {}, "/dns"))
    if inv.npm_ok:
        hosts = inv.hosts
        n = sum(1 for h in hosts if h.host.nginx_online is False)
        if n:
            out.append(Finding("danger", "nginx_error", {"count": n}, "/hosts#f-nginx"))
        n = sum(1 for h in hosts if h.cert and h.cert.info and h.cert.info.expired(now))
        if n:
            out.append(Finding("danger", "host_cert_expired", {"count": n}, "/hosts#f-cert"))
        n = sum(1 for h in hosts if h.uncovered or h.cert_unknown)
        if n:
            out.append(Finding("warn", "host_cert_mismatch", {"count": n}, "/hosts#f-cert"))
    if cmp is not None:
        for cat, level in (("open", "danger"), ("missing", "danger"), ("orphan", "warn"), ("ip_direct", "warn"),
                           ("disabled", "info")):
            if cmp.counts.get(cat):
                out.append(Finding(level, f"dns_{cat}", {"count": cmp.counts[cat]}, f"/dns#cat-{cat}"))
        if cmp.counts.get("unknown_npm"):
            out.append(Finding("warn", "dns_unknown_npm", {"count": cmp.counts["unknown_npm"]}, "/connection"))
    if inv.npm_ok:
        main = inv.main_cert
        n = sum(1 for h in inv.hosts if h.host.certificate_id and h.host.certificate_id != inv.main_cert_id)
        if n:
            out.append(Finding("info", "not_main_cert", {"count": n}, "/hosts#f-other"))
        if main and main.info:
            for c in inv.certs.values():
                if c.status == "valid_unused" and c.info and c.info.not_after > main.info.not_after:
                    out.append(Finding("info", "newer_cert", {"name": c.npm.name or f"#{c.npm.id}",
                                                              "until": c.info.not_after}, "/certificates"))
        n = sum(1 for c in inv.certs.values() if c.status == "expired_unused")
        if n:
            out.append(Finding("warn", "expired_unused", {"count": n}, "/certificates#f-expired_unused"))
    return out
