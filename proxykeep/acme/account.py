# SPDX-License-Identifier: GPL-3.0-or-later
"""The ACME account of this installation: registered once by hand (`proxykeep
acme-register --accept-terms`), read by `proxykeep check`.

The order of the steps matters: the key is on the disk before the CA hears of it, and the
account's address is saved after the CA's answer. A stop in between loses nothing – the
next run finds the key and asks the CA for its account before it registers one.
"""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

import httpx

from proxykeep.acme.client import AcmeClient, AcmeError
from proxykeep.acme.jws import mac_key
from proxykeep.acme.keystore import MISSING, KeyStore, KeyStoreError
from proxykeep.config import Settings, verify_context
from proxykeep.providers import READ_TIMEOUT, WRITE_TIMEOUT, Check, ProviderError

log = logging.getLogger("proxykeep.acme")


class TermsNotAccepted(RuntimeError):
    def __init__(self, terms: str | None):
        self.terms = terms
        super().__init__("the terms of the CA were not accepted")


class BindingMissing(RuntimeError):
    """The CA wants an external account binding and none is configured."""


def store(settings: Settings) -> KeyStore:
    return KeyStore(settings.data_dir, settings.acme_key_secret)


def open_client(settings: Settings, key, account: str | None, *, timeout: httpx.Timeout = WRITE_TIMEOUT,
                transport: httpx.BaseTransport | None = None) -> AcmeClient:
    return AcmeClient(settings.acme_directory, key, account, verify=verify_context(settings.extra_ca_file),
                      timeout=timeout, transport=transport)


def register(settings: Settings, *, accept_terms: bool, transport: httpx.BaseTransport | None = None):
    """The account, created if the CA has none for our key. Raises TermsNotAccepted,
    BindingMissing, AcmeError or KeyStoreError."""
    keys = store(settings)
    directory = settings.acme_directory
    try:
        key, fresh = keys.account(directory), False
    except KeyStoreError as exc:
        if exc.code != MISSING:
            raise
        key, fresh = None, True
    with open_client(settings, key, None, transport=transport) as client:
        offer = client.directory()
        account = None if fresh else client.find_account()
        if account is None:
            if not accept_terms:
                raise TermsNotAccepted(offer.terms)
            if offer.binding_required and not settings.acme_eab_kid:
                raise BindingMissing
            if fresh:
                key = keys.create_account(directory)
                client.use_key(key)
            eab = (settings.acme_eab_kid, mac_key(settings.acme_eab_hmac)) if settings.acme_eab_kid else None
            account = client.register(email=settings.acme_email, eab=eab)
            log.info("ACME account registered at %s", urlsplit(directory).hostname)
    keys.save_account_url(directory, key, account.url)
    return account


def check(settings: Settings, transport: httpx.BaseTransport | None = None) -> list[Check]:
    """Lines of the connection test: the CA answers, the account is there and valid."""
    keys, key, url, problem = store(settings), None, None, None
    try:
        key = keys.account(settings.acme_directory)
        url = keys.account_url(settings.acme_directory, key)
    except KeyStoreError as exc:
        problem = exc.code
    out: list[Check] = []
    with open_client(settings, key, url, timeout=READ_TIMEOUT, transport=transport) as client:
        try:
            offer = client.directory()
            out.append(Check("acme", "directory", "ok",
                             "detail.acme.binding" if offer.binding_required else "detail.acme.directory"))
        except ProviderError as exc:
            out.append(Check("acme", "directory", "fail", f"err.{exc.kind}", {"status": exc.status or ""}))
            return out
        if problem == MISSING:
            out.append(Check("acme", "account", "warn", "detail.acme.no_account"))
            return out
        if problem is not None:
            out.append(Check("acme", "account", "fail", f"detail.acme.key_{problem}"))
            return out
        try:
            account = client.read_account() if url else client.find_account()
        except AcmeError as exc:
            if exc.problem is not None:
                out.append(Check("acme", "account", "fail", "detail.acme.refused",
                                 {"type": exc.type or "?", "detail": exc.problem.detail}))
            else:
                out.append(Check("acme", "account", "fail", f"err.{exc.kind}", {"status": exc.status or ""}))
            return out
        if account is None:
            out.append(Check("acme", "account", "warn", "detail.acme.no_account"))
        else:
            ok = account.status == "valid"
            out.append(Check("acme", "account", "ok" if ok else "fail",
                             "detail.acme.account" if ok else "detail.acme.account_state", {"state": account.status}))
    return out
