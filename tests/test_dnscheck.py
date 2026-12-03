# SPDX-License-Identifier: GPL-3.0-or-later
"""DNS comparison: AdGuard's matching rules and every category."""

import pytest

from proxykeep.dnscheck import CATEGORIES, compare, follow, rewrite_for
from proxykeep.providers.dns import Rewrite
from proxykeep.providers.npm import parse_proxy_host

import scenario


def _rewrites():
    return [Rewrite(r["domain"], r["answer"], r["enabled"]) for r in scenario.adguard().rewrites]


def _hosts():
    return [parse_proxy_host(h) for h in scenario.npm().hosts]


def test_is_public():
    from proxykeep.dnscheck import is_public
    assert not is_public("192.0.2.1")            # documentation range
    assert not is_public("127.0.0.1") and not is_public("fe80::1") and not is_public("not-an-ip")


def test_exact_beats_wildcard_and_longest_wildcard_wins():
    rw = [Rewrite("*.example.org", "192.0.2.1"), Rewrite("*.lab.example.org", "192.0.2.2"),
          Rewrite("x.lab.example.org", "192.0.2.3"), Rewrite("off.example.org", "192.0.2.4", enabled=False)]
    assert rewrite_for("x.lab.example.org", rw).answer == "192.0.2.3"
    assert rewrite_for("y.lab.example.org", rw).answer == "192.0.2.2"
    assert rewrite_for("deep.y.lab.example.org", rw).answer == "192.0.2.2"   # AdGuard wildcards go any depth
    assert rewrite_for("lab.example.org", rw).answer == "192.0.2.1"
    assert rewrite_for("example.org", rw) is None
    assert rewrite_for("off.example.org", rw).answer == "192.0.2.1"
    assert rewrite_for("off.example.org", rw, only_enabled=False).answer == "192.0.2.4"
    assert rewrite_for("OFF.Example.org.", rw, only_enabled=False).answer == "192.0.2.4"


def test_follow_ends():
    rw = [Rewrite("a.example.org", "b.example.org"), Rewrite("b.example.org", "192.0.2.1"),
          Rewrite("up.example.org", "a"), Rewrite("open.example.org", "nowhere.example.org"),
          Rewrite("l1.example.org", "l2.example.org"), Rewrite("l2.example.org", "l1.example.org"),
          Rewrite("v6.example.org", "2001:db8::1")]
    assert follow("a.example.org", rw) == follow("A.example.org.", rw)
    assert follow("a.example.org", rw).hops == ("b.example.org", "192.0.2.1")
    assert follow("a.example.org", rw).end == "ip"
    assert follow("up.example.org", rw).end == "upstream"
    assert follow("open.example.org", rw).end == "external"      # AdGuard asks upstream for nowhere.example.org
    assert follow("l1.example.org", rw).end == "loop"
    assert follow("none.example.org", rw).end == "none"
    assert follow("v6.example.org", rw).ip == "2001:db8::1"


def test_several_entries_for_one_name():
    rw = [Rewrite("app.example.org", "2001:db8:0::10"), Rewrite("app.example.org", "192.0.2.10"),
          Rewrite("mixed.example.org", "192.0.2.99"), Rewrite("mixed.example.org", "npm.example.org"),
          Rewrite("npm.example.org", "192.0.2.10"),
          Rewrite("x.example.org", "192.0.2.50"), Rewrite("x.example.org", "192.0.2.10")]
    dual = follow("app.example.org", rw)
    assert dual.ips == ("2001:db8::10", "192.0.2.10") and dual.hops == ("2001:db8::10, 192.0.2.10",)
    assert follow("mixed.example.org", rw).ips == ("192.0.2.10",)            # the CNAME entry wins
    assert rewrite_for("mixed.example.org", rw).answer == "npm.example.org"
    hosts = [parse_proxy_host({"id": 1, "domain_names": ["app.example.org", "mixed.example.org"], "enabled": True})]
    cmp = compare(hosts, rw, "npm.example.org")
    assert cmp.by_domain()["app.example.org"].category == "ip_direct"        # NPM's address is among them
    assert cmp.by_domain()["mixed.example.org"].category == "ok"
    rows = {(r.domain, r.answer): r.category for r in cmp.rewrites}
    assert rows[("x.example.org", "192.0.2.10")] == "orphan"                 # each entry with its own answer
    assert rows[("x.example.org", "192.0.2.50")] == "own"


def test_entry_pointing_at_itself_is_an_exception():
    rw = [Rewrite("*.example.org", "192.0.2.10"), Rewrite("app.example.org", "app.example.org")]
    chain = follow("app.example.org", rw)
    assert chain.end == "upstream" and chain.ips == ()
    hosts = [parse_proxy_host({"id": 1, "domain_names": ["app.example.org"], "enabled": True})]
    assert compare(hosts, rw, None).by_domain()["app.example.org"].category == "upstream"


def test_cname_to_a_name_without_rewrite():
    rw = [Rewrite("app.example.org", "npm.example.org"), Rewrite("ext.example.org", "elsewhere.example.org")]
    hosts = [parse_proxy_host({"id": 1, "domain_names": ["app.example.org", "ext.example.org"], "enabled": True})]
    # the rewrite target itself is only known upstream; with an answer for it the CNAME reaches NPM
    cmp = compare(hosts, rw, "npm.example.org", resolve={"npm.example.org": ("192.0.2.10",)}.get)
    assert cmp.npm_ip == "192.0.2.10"
    assert cmp.by_domain()["app.example.org"].category == "ok"
    assert cmp.by_domain()["ext.example.org"].category == "external"
    # ending at the rewrite target's name reaches NPM even before its address is known
    plain = compare(hosts, rw + [Rewrite("gone.example.org", "npm.example.org")], "npm.example.org")
    assert plain.npm_ip is None and plain.by_domain()["app.example.org"].category == "ok"
    assert {r.domain: r.category for r in plain.rewrites}["gone.example.org"] == "orphan"


def test_ipv6_spelling_and_differs():
    rw = [Rewrite("npm.example.org", "2001:db8:0::10"), Rewrite("app.example.org", "2001:db8::10"),
          Rewrite("v4.example.org", "192.0.2.10"), Rewrite("v4.example.org", "192.0.2.11")]
    hosts = [parse_proxy_host({"id": 1, "domain_names": ["app.example.org", "v4.example.org"], "enabled": True})]
    cmp = compare(hosts, rw, "npm.example.org", resolve={"app.example.org": ("192.0.2.77",),
                                                        "v4.example.org": ("192.0.2.11", "192.0.2.12")}.get)
    by = cmp.by_domain()
    assert by["app.example.org"].category == "ip_direct"                     # same address, other spelling
    assert not by["app.example.org"].differs                                 # IPv6 chain: no IPv4 to compare
    assert not by["v4.example.org"].differs                                  # one common address is enough
    cmp = compare(hosts, rw, "npm.example.org", resolve={"v4.example.org": ("192.0.2.12",)}.get)
    assert cmp.by_domain()["v4.example.org"].differs


def test_disabled_wildcard_and_target_are_disabled():
    rw = [Rewrite("*.lab.example.org", "192.0.2.50", enabled=False), Rewrite("npm.example.org", "192.0.2.10", False)]
    assert {r.domain: r.category for r in compare([], rw, "npm.example.org").rewrites} == {
        "*.lab.example.org": "disabled", "npm.example.org": "disabled"}


def test_long_chain_counts_as_loop():
    rw = [Rewrite(f"h{i}.example.org", f"h{i + 1}.example.org") for i in range(20)]
    assert follow("h0.example.org", rw).end == "loop"


def test_every_category_of_the_scenario_with_resolver(testnet_is_public):
    cmp = compare(_hosts(), _rewrites(), "npm.example.org", resolve=scenario.RESOLVED.get)
    got = {r.domain: r.category for r in cmp.domains}
    assert got == scenario.EXPECTED
    assert {r.domain: r.category for r in cmp.rewrites} == scenario.EXPECTED_WITHOUT_HOST
    assert cmp.npm_ip == scenario.NPM_IP
    assert list(cmp.counts) == [c for c in CATEGORIES if c in cmp.counts]     # display order
    assert sum(cmp.counts.values()) == len(cmp.domains) + len(cmp.rewrites)
    assert cmp.differs == 1 and cmp.by_domain()["www.example.org"].differs
    assert cmp.resolved


def test_without_resolver_public_and_missing_are_no_rewrite():
    cmp = compare(_hosts(), _rewrites(), "npm.example.org")
    by = cmp.by_domain()
    assert by["public.example.org"].category == "no_rewrite"
    assert by["lost.example.org"].category == "no_rewrite"
    assert by["public.example.org"].resolved is None and cmp.differs == 0 and not cmp.resolved


def test_not_checked_name_stays_no_rewrite():
    cmp = compare(_hosts(), _rewrites(), "npm.example.org", resolve={"lost.example.org": ()}.get)
    assert cmp.by_domain()["public.example.org"].category == "no_rewrite"     # budget ran out for it
    assert cmp.by_domain()["lost.example.org"].category == "missing"


@pytest.mark.parametrize("target", [None, "unknown.example.org"])
def test_unknown_npm_address(target):
    cmp = compare(_hosts(), _rewrites(), target)
    assert cmp.npm_ip is None
    assert cmp.by_domain()["app.example.org"].category == "unknown_npm"
    assert {r.domain: r.category for r in cmp.rewrites}["gone.example.org"] == "own"   # cannot call it an orphan


def test_npm_address_from_the_resolver_when_the_target_has_no_rewrite():
    rw = [Rewrite("app.example.org", "npm.example.org"), Rewrite("npm.example.org", "a")]
    cmp = compare(_hosts()[:1], rw, "npm.example.org", resolve={"npm.example.org": ("192.0.2.10",)}.get)
    assert cmp.npm_ip == "192.0.2.10"
    assert cmp.by_domain()["app.example.org"].category == "upstream"


def test_domain_that_is_the_target_and_wildcard_flag():
    hosts = [parse_proxy_host({"id": 1, "domain_names": ["npm.example.org", "x.lab.example.org"], "enabled": True})]
    rw = [Rewrite("npm.example.org", "192.0.2.10"), Rewrite("*.lab.example.org", "npm.example.org")]
    by = compare(hosts, rw, "npm.example.org").by_domain()
    assert by["npm.example.org"].category == "target"
    assert by["x.lab.example.org"].category == "ok" and by["x.lab.example.org"].wildcard


def test_npm_has_several_addresses():
    rw = [Rewrite("npm.example.org", "2001:db8::10"), Rewrite("npm.example.org", "192.0.2.10"),
          Rewrite("app.example.org", "192.0.2.10")]
    hosts = [parse_proxy_host({"id": 1, "domain_names": ["app.example.org"], "enabled": True})]
    cmp = compare(hosts, rw, "npm.example.org")
    assert cmp.npm_ips == ("2001:db8::10", "192.0.2.10")
    assert cmp.by_domain()["app.example.org"].category == "ip_direct"


def test_several_entries_on_the_same_wildcard():
    rw = [Rewrite("*.example.org", "192.0.2.10"), Rewrite("*.example.org", "2001:db8::10")]
    assert follow("a.example.org", rw).ips == ("192.0.2.10", "2001:db8::10")


def test_ipv4_mapped_ipv6_is_not_compared_as_ipv4():
    rw = [Rewrite("app.example.org", "::ffff:192.0.2.10")]
    hosts = [parse_proxy_host({"id": 1, "domain_names": ["app.example.org"], "enabled": True})]
    cmp = compare(hosts, rw, None, resolve={"app.example.org": ("192.0.2.99",)}.get)
    assert not cmp.by_domain()["app.example.org"].differs
