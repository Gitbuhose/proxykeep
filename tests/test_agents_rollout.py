# SPDX-License-Identifier: GPL-3.0-or-later
"""Agent targets (stage 3d) and ordered certificates (stage 4), against SQLite and MySQL: the
roll-out without a person puts the certificate ready for the agents, and the page of an order sends
it to them by a click."""

from __future__ import annotations

import secrets

import pytest
from sshhelp import answer_for
from test_orders import automatic, fetched, main_ends_in, make  # noqa: F401 - make is a fixture
from test_rollout import GOOD, LEFT, Targets, again, all_runs, go, on, roll

from proxykeep import sshpush, sshtargets
from proxykeep.agents import deliver, targets
from proxykeep.agents.vault import Vault
from proxykeep.privdir import LOCKED, KeyStoreError

SAID = targets.Agent("192.0.2.45", "web01", "1")


class Agents:
    """Agent targets beside the site of the other tests, asked for their certificate by hand."""

    def __init__(self, site):
        self.site, self.vault, self.tokens = site, Vault(site.settings.data_dir), {}

    def add(self, name, ticked=True, paired=True):
        target_id = targets.add(self.site.engine, name, ticked)
        if paired:
            self.pair(target_id)
        return target_id

    def pair(self, target_id, store=None):
        token = self.tokens[target_id] = secrets.token_urlsafe(32)
        targets.pair(self.site.engine, store or self.vault.store_id(), targets.new_code(self.site.engine, target_id),
                     token, SAID)

    def log(self):
        with self.site.engine.connect() as conn:
            return deliver.recent(conn)

    def install(self, target_id, status=0, line=None):
        token = self.tokens[target_id]
        row = targets.sign_in(self.site.engine, self.vault.store_id(), token, SAID)
        parcel = deliver.fetch(self.site.engine, self.vault, row, token, at_once=True)
        line = line or answer_for(parcel.payload.reveal().encode())
        deliver.report(self.site.engine, self.vault, row, parcel.delivery_id, status, line)
        return parcel


@pytest.fixture
def auto(make):  # noqa: F811
    site = make({"ACME_ROLLOUT": "auto"})
    site.agents = Agents(site)
    return site


@pytest.fixture
def both(make, tmp_path):  # noqa: F811
    t = Targets(make, tmp_path, "box")
    t.agents = Agents(t.site)
    return t


# --- the roll-out without a person -----------------------------------------------------------------

def test_ready_for_the_agents_after_the_hosts(auto, caplog):
    caplog.set_level("DEBUG")
    svc = auto.agents.add("svc")
    auto.agents.add("by-hand", ticked=False)
    auto.agents.add("never-connected", paired=False)
    i = go(auto)
    r, o = roll(auto, i), auto.get(i)
    assert r.status == "done" and on(auto, 26) == LEFT                 # through, though nobody has asked yet
    [d] = auto.agents.log()
    assert (d.target_name, d.actor, d.cert_action_id, d.open) == ("svc", "", o.cert_action_id, True)
    assert 'id="offer-summary"' in auto.c.get(f"/orders/{i}").text
    assert auto.agents.install(svc).sha256 == o.sha256.replace(":", "").lower()
    assert auto.agents.log()[0].color == "green"
    assert not o.key_gone and auto.settle(i).key_gone                  # the key of the order has its own end
    assert "PRIVATE KEY" not in caplog.text


def test_nothing_is_written_without_such_a_target(auto):
    assert roll(auto, go(auto)).status == "done" and not (auto.folder.parent / "agents").exists()


def test_not_before_a_host_serves_it(auto):
    auto.agents.add("svc")
    auto.kw["probe"].error = "timeout"
    i = go(auto)
    assert roll(auto, i).error == "run" and auto.agents.log() == []
    auto.kw["probe"].error = None
    assert again(auto, i).status == "done" and len(auto.agents.log()) == 1


def test_ssh_target_that_is_off_does_not_hold_up_the_agent(both):
    svc = both.agents.add("svc")
    both.answer["box"] = sshpush.Outcome(sshpush.YELLOW, "unreachable")
    i = go(both.site)
    r = roll(both.site, i)
    assert (r.status, r.error, r.params) == ("running", "targets", {"n": 1}) and len(both.agents.log()) == 1
    again(both.site, i)
    both.agents.install(svc)
    again(both.site, i)
    both.answer.clear()
    assert again(both.site, i).status == "done"
    assert len(both.agents.log()) == 1                                 # neither waiting nor confirmed twice


def test_withdrawn_stays_withdrawn(both):
    both.agents.add("svc")
    both.answer["box"] = sshpush.Outcome(sshpush.YELLOW, "unreachable")
    i = go(both.site)
    [d] = both.agents.log()
    page = f"/agents/{d.target_id}"
    both.site.post(f"{page}/withdraw", page=page)
    both.answer.clear()
    assert again(both.site, i).status == "done" and [d.kind for d in both.agents.log()] == ["withdrawn"]


def test_unusable_ssh_key_does_not_hold_up_the_agent(both):
    both.agents.add("svc")
    both.key.write_bytes(b"nonsense")
    i = go(both.site)
    assert roll(both.site, i).error == "ssh_key" and len(both.agents.log()) == 1 and both.sent == []


@pytest.mark.parametrize("ssh", [False, True])
def test_parcel_that_cannot_be_written_is_tried_again(both, monkeypatch, ssh):
    auto = both.site
    if not ssh:
        sshtargets.remove(auto.engine, 1)
    both.agents.add("svc")
    real, broken = Vault.put, [True]

    def put(self, *args):
        if broken[0]:
            raise KeyStoreError(LOCKED, "parcel")
        return real(self, *args)
    monkeypatch.setattr(Vault, "put", put)
    i = go(auto)
    r = roll(auto, i)
    assert (r.status, r.error, r.params) == ("running", "agents", {"n": 1})
    page = auto.c.get(f"/orders/{i}").text
    assert auto.c.app.state.pk.translator.t("en", "rollout.err.agents", n=1) in page
    broken[0] = False
    assert again(auto, i).status == "done" and [d.open for d in both.agents.log()] == [True, False]
    assert both.sent == ["box"] * ssh                                  # once, and it holds nothing up


def test_target_of_another_container_is_its_own_matter(auto):
    target_id = auto.agents.add("svc", paired=False)
    auto.agents.pair(target_id, store="f" * 32)
    assert roll(auto, go(auto)).status == "done" and auto.agents.log() == []


def test_undone_just_before_it_is_ready(auto, monkeypatch):
    """Somebody undoes the switch while the last checks run: the agents get nothing."""
    auto.agents.add("svc")
    real = sshpush.bundle

    def bundle(*args):
        if done := all_runs(auto):
            auto.post(f"/runs/{done[0].id}/undo", page=f"/runs/{done[0].id}")
        return real(*args)
    monkeypatch.setattr(sshpush, "bundle", bundle)
    i = go(auto)
    assert (roll(auto, i).error, auto.agents.log()) == ("undone", []) and on(auto, 26) == GOOD | LEFT


def test_key_deleted_before_it_is_ready(auto):
    auto.agents.add("svc")
    main_ends_in(auto, 15)
    i = automatic(auto).id

    def on_put(hid, body):
        if auto.get(i).key_until > auto.at:
            auto.post(f"/orders/{i}/end", page=f"/orders/{i}", what="forget")
    auto.npm.on_put = on_put
    auto.drive(i, "uploaded")
    r = roll(auto, i)
    assert (r.status, r.error, r.params) == ("failed", "key_gone", {"n": 1}) and auto.agents.log() == []


# --- by a click -----------------------------------------------------------------------------------------

def test_order_to_agents_by_a_click_and_once_more(make):  # noqa: F811
    site = make()
    agents = Agents(site)
    svc = agents.add("svc")
    i = fetched(site)
    page = site.c.get(f"/orders/{i}").text
    assert f'name="agent_{svc}" value="1" checked' in page
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}", **{"name": "", f"agent_{svc}": "1"})
    o = site.tick(i)
    assert o.status == "uploaded" and not o.key_gone and agents.log()[0].cert_action_id == o.cert_action_id
    assert agents.install(svc).sha256 == o.sha256.replace(":", "").lower()
    count, late = len(site.npm.certs), agents.add("late")              # a target set up after the order
    r = site.post(f"/orders/{i}/upload", page=f"/orders/{i}", **{f"agent_{late}": "1"})
    assert r.headers["location"] == f"/orders/{i}" and len(site.npm.certs) == count
    assert 'id="offer-summary"' in site.c.get(f"/orders/{i}").text
    assert [d.target_name for d in agents.log()] == ["late", "svc"]
    assert site.post(f"/orders/{i}/upload", page=f"/orders/{i}").status_code == 400    # nothing ticked
    site.settle(i)
    assert site.keys() == [] and agents.install(late)                  # the parcel outlives the order's key


def test_key_goes_at_once_without_any_target(make):  # noqa: F811
    site = make()
    i = fetched(site)
    site.post(f"/orders/{i}/upload", page=f"/orders/{i}", name="")
    site.worker.tick()
    assert site.get(i).key_gone
