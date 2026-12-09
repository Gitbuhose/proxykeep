# SPDX-License-Identifier: GPL-3.0-or-later
"""Writing rewrites against a real AdGuard Home (CI job `npm-live`, prepared by
setup_adguard.py). Measures what the provider and docs/design.md rely on; the fake in
tests/fakes/adguard.py follows it. Outside that job the variables are missing and the file
is skipped."""

from __future__ import annotations

import os

import pytest

from proxykeep.providers import HTTP, ProviderError
from proxykeep.providers.dns import Rewrite
from proxykeep.providers.dns.adguard import AdGuard

URL = os.environ.get("PROXYKEEP_LIVE_ADGUARD_URL")
pytestmark = pytest.mark.skipif(not URL, reason="PROXYKEEP_LIVE_ADGUARD_URL not set (only in the npm-live CI job)")


@pytest.fixture
def ag():
    with AdGuard(URL, os.environ["PROXYKEEP_LIVE_ADGUARD_USER"], os.environ["PROXYKEEP_LIVE_ADGUARD_PASSWORD"]) as c:
        for rw in c.list():                      # every test starts from an empty list
            c.delete(rw)
        assert c.list() == []
        yield c


def entries(ag: AdGuard) -> list[tuple[str, str, str, bool]]:
    return [(r.domain, r.answer, r.raw_answer, r.enabled) for r in ag.list()]


def test_add_appends_duplicates_and_normalises_the_domain_only(ag):
    ag.add(Rewrite("App.Example.org.", "NPM.example.org"))
    ag.add(Rewrite("app.example.org", "NPM.example.org"))
    got = entries(ag)
    print(f"measured: two adds -> {got}")
    assert got == [("app.example.org", "npm.example.org", "NPM.example.org", True)] * 2


def test_add_refuses_an_answer_that_is_no_name(ag):
    with pytest.raises(ProviderError) as exc:
        ag.add(Rewrite("bad.example.org", "not a name!"))
    assert (exc.value.kind, exc.value.status) == (HTTP, 400)
    assert ag.list() == []


def test_delete_needs_the_stored_spelling_and_takes_every_equal_entry(ag):
    for _ in range(2):
        ag.add(Rewrite("app.example.org", "NPM.example.org"))
    ag.add(Rewrite("other.example.org", "npm.example.org"))
    ag.delete(Rewrite("app.example.org", "npm.example.org"))    # other spelling: 200, nothing gone
    assert len(ag.list()) == 3
    stored = next(r for r in ag.list() if r.domain == "app.example.org")
    ag.delete(stored)                                            # raw_answer: both duplicates go
    got = entries(ag)
    print(f"measured: delete of a duplicated entry leaves {got}")
    assert got == [("other.example.org", "npm.example.org", "npm.example.org", True)]
    ag.delete(Rewrite("gone.example.org", "x.example.org"))     # nothing matches: still no error


def test_update_in_place_keeps_order_and_sets_enabled(ag):
    ag.add(Rewrite("one.example.org", "192.0.2.10", enabled=False))
    ag.add(Rewrite("two.example.org", "npm.example.org"))
    (old, _) = ag.list()
    ag.update(old, Rewrite("one.example.org", "npm.example.org", enabled=True))
    got = entries(ag)
    print(f"measured: update -> {got}")
    assert got == [("one.example.org", "npm.example.org", "npm.example.org", True),
                   ("two.example.org", "npm.example.org", "npm.example.org", True)]


def test_update_of_a_missing_entry_is_400(ag):
    with pytest.raises(ProviderError) as exc:
        ag.update(Rewrite("gone.example.org", "x.example.org"), Rewrite("gone.example.org", "npm.example.org"))
    assert (exc.value.kind, exc.value.status) == (HTTP, 400)
