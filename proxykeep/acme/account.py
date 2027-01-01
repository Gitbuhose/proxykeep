# SPDX-License-Identifier: GPL-3.0-or-later
"""The ACME account of this installation: registered once by hand (`proxykeep
acme-register --accept-terms`) or taken over from another ACME client (`proxykeep
acme-import-account`), read by `proxykeep check`.

The order of the steps matters: the key is on the disk before the CA hears of it, and the
account's address is saved after the CA's answer. A stop in between loses nothing – the
next run finds the key and asks the CA for its account before it registers one.

Why take one over: a CA may tie a bought certificate to the account that ordered it first
(measured), and an external account binding may register only one account. Another account of
the same customer then gets no certificate.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from proxykeep.acme.client import AcmeClient, AcmeError
from proxykeep.acme.jws import AccountKey, mac_key, thumbprint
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


class NoSuchAccount(RuntimeError):
    """The CA knows no account for this key."""


class OtherKey(RuntimeError):
    """Another account key is in use here and was not to be replaced."""


class OrderRunning(RuntimeError):
    """An order belongs to the account that placed it: it could not go on with another one."""


class JobBusy(RuntimeError):
    """The background job is at work, or was stopped in the middle of it a moment ago."""


@dataclass(frozen=True)
class Adopted:
    status: str
    kept: str | None          # file with the key that was here before


def store(settings: Settings) -> KeyStore:
    return KeyStore(settings.data_dir, settings.acme_key_secret)


def ready(settings: Settings) -> bool:
    """Is there an account here? A key alone is none: a registration the CA refused leaves one.
    Raises KeyStoreError if there is no key or it cannot be used. Looks at files only."""
    keys = store(settings)
    return keys.account_url(settings.acme_directory, keys.account(settings.acme_directory)) is not None


def open_client(settings: Settings, key, account: str | None, *, timeout: httpx.Timeout = WRITE_TIMEOUT,
                transport: httpx.BaseTransport | None = None) -> AcmeClient:
    return AcmeClient(settings.acme_directory, key, account, verify=verify_context(settings.extra_ca_file),
                      timeout=timeout, transport=transport)


def recover(settings: Settings, transport: httpx.BaseTransport | None = None) -> bool:
    """`ready`, and if only the account's address is missing (not saved, lost), ask the CA for it.
    Raises KeyStoreError (no key either) or AcmeError."""
    if ready(settings):
        return True
    keys = store(settings)
    key = keys.account(settings.acme_directory)
    with open_client(settings, key, None, timeout=READ_TIMEOUT, transport=transport) as client:
        account = client.find_account()
    if account is None or account.status != "valid":
        return False
    keys.save_account_url(settings.acme_directory, key, account.url)
    log.info("address of the ACME account at %s saved again", urlsplit(settings.acme_directory).hostname)
    return True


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
    if account.status == "valid":                          # a closed one is none to order with
        keys.save_account_url(directory, key, account.url)
    return account


def _refuse_other(keys: KeyStore, directory: str, key: AccountKey, replace: bool) -> bool:
    """True if `key` is in use here already; raises OtherKey if another one is and must stay."""
    try:
        if thumbprint(keys.account(directory)) == thumbprint(key):
            return True
    except KeyStoreError as exc:
        if exc.code == MISSING:
            return False
    if not replace:                                        # also one that does not open
        raise OtherKey
    return False


def adopt(settings: Settings, key: AccountKey, *, replace: bool,
          standstill: Callable[[], AbstractContextManager],
          transport: httpx.BaseTransport | None = None) -> Adopted:
    """Use an account that another client registered. Nothing changes here unless the CA
    calls it valid. `standstill` raises OrderRunning or JobBusy, or keeps the background job
    from working on an order while the key changes. Raises OtherKey, NoSuchAccount, OrderRunning,
    JobBusy, AcmeError or KeyStoreError."""
    keys = store(settings)
    directory = settings.acme_directory
    same = _refuse_other(keys, directory, key, replace)
    with open_client(settings, key, None, transport=transport) as client:
        account = client.find_account(strict=True)
    if account is None:
        raise NoSuchAccount
    if account.status != "valid" or same:
        return Adopted(account.status, None)
    with standstill():
        if _refuse_other(keys, directory, key, replace):   # again: the CA took its time to answer
            return Adopted(account.status, None)
        kept = keys.replace_account(directory, key)
        log.info("ACME account at %s taken over from another client", urlsplit(directory).hostname)
        try:
            keys.save_account_url(directory, key, account.url)
        except KeyStoreError:                              # the key is in place, and that decides;
            pass                                           # logged there, `recover` asks the CA
    return Adopted(account.status, kept)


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
