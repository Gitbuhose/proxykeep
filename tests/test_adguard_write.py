# SPDX-License-Identifier: GPL-3.0-or-later
"""Writing rewrites through the AdGuard provider (stage 3). The fake follows what was
measured on AdGuard Home v1.0.2; tests_live/test_adguard_live.py checks the same against
the real thing."""

from __future__ import annotations

import pytest

from proxykeep.providers import HTTP, ProviderError
from proxykeep.providers.dns import Rewrite
from proxykeep.providers.dns.adguard import AdGuard

from fakes.adguard import FakeAdGuard


def _client(fake: FakeAdGuard) -> AdGuard:
    return AdGuard("http://adguard.example.org", fake.user, fake.password, transport=fake.transport())


def test_list_keeps_the_stored_answer():
    fake = FakeAdGuard(rewrites=[{"domain": "app.example.org", "answer": "NPM.example.org", "enabled": True}])
    with _client(fake) as ag:
        (rw,) = ag.list()
    assert rw.answer == "npm.example.org" and rw.raw_answer == "NPM.example.org"
    # the stored spelling takes no part in comparisons
    assert rw == Rewrite("app.example.org", "npm.example.org", True)


def test_add_sends_json_and_appends():
    fake = FakeAdGuard(rewrites=[])
    with _client(fake) as ag:
        ag.add(Rewrite("new.example.org", "npm.example.org"))
        assert ag.list() == [Rewrite("new.example.org", "npm.example.org", True)]
    assert fake.writes == [("/control/rewrite/add",
                            {"domain": "new.example.org", "answer": "npm.example.org", "enabled": True})]


def test_delete_uses_the_stored_spelling():
    fake = FakeAdGuard(rewrites=[{"domain": "app.example.org", "answer": "NPM.example.org", "enabled": True}])
    with _client(fake) as ag:
        (rw,) = ag.list()
        ag.delete(rw)
        assert ag.list() == []
    assert fake.writes[-1] == ("/control/rewrite/delete", {"domain": "app.example.org", "answer": "NPM.example.org"})


def test_delete_without_stored_spelling_misses_quietly():
    """What AdGuard does (measured): a delete in another spelling answers 200 and removes
    nothing – the reason the provider keeps raw_answer and callers read back."""
    fake = FakeAdGuard(rewrites=[{"domain": "app.example.org", "answer": "NPM.example.org", "enabled": True}])
    with _client(fake) as ag:
        ag.delete(Rewrite("app.example.org", "npm.example.org"))
        assert len(ag.list()) == 1


def test_update_targets_the_stored_spelling_and_sends_enabled():
    fake = FakeAdGuard(rewrites=[{"domain": "app.example.org", "answer": "Device.example.org", "enabled": False}])
    with _client(fake) as ag:
        (old,) = ag.list()
        ag.update(old, Rewrite("app.example.org", "npm.example.org", True))
        assert ag.list() == [Rewrite("app.example.org", "npm.example.org", True)]
    path, body = fake.writes[-1]
    assert path == "/control/rewrite/update"
    assert body == {"target": {"domain": "app.example.org", "answer": "Device.example.org"},
                    "update": {"domain": "app.example.org", "answer": "npm.example.org", "enabled": True}}


def test_update_of_a_missing_entry_is_an_error():
    fake = FakeAdGuard(rewrites=[])
    with _client(fake) as ag, pytest.raises(ProviderError) as exc:
        ag.update(Rewrite("gone.example.org", "x.example.org"), Rewrite("gone.example.org", "npm.example.org"))
    assert exc.value.kind == HTTP and exc.value.status == 400


def test_write_error_carries_no_body():
    fake = FakeAdGuard(rewrites=[])
    fake.fail_write = 500
    with _client(fake) as ag, pytest.raises(ProviderError) as exc:
        ag.add(Rewrite("new.example.org", "npm.example.org"))
    assert exc.value.status == 500 and "error" not in str(exc.value).replace("ProviderError", "")
