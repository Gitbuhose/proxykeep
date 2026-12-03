# SPDX-License-Identifier: GPL-3.0-or-later
"""One installation with every finding the read-only pages know, modelled on the measured
HomeKeep set-up (NPM 2.17.1, AdGuard Home): most hosts on one bought wildcard
certificate, internal rewrites to `npm.<domain>`, a few exceptions."""

from __future__ import annotations

from certgen import chain_pem, leaf, pem
from fakes.adguard import FakeAdGuard
from fakes.npm import FakeNpm

KEY_IN_META = "-----BEGIN PRIVATE KEY-----\nSCENARIO-SECRET-KEY\n-----END PRIVATE KEY-----"
NPM_IP = "192.0.2.10"


def npm() -> FakeNpm:
    f = FakeNpm()
    chain = chain_pem()
    f.cert(26, "example.org_H2_2026", pem(leaf(days_left=90)), chain)                       # main
    f.cert(25, "example.org_2025", pem(leaf(days_left=-10)), chain)                         # expired, unused
    f.cert(27, "example.org_2027", pem(leaf(days_left=150)), chain)                         # newer, one host
    f.cert(28, "leaky", pem(leaf(("leaky.example.org",), days_left=60)), None,              # a version that
           domains=("leaky.example.org",), extra_meta={"certificate_key": KEY_IN_META})     # sends the key
    f.cert(30, "example.org_2027b", pem(leaf(days_left=180)), chain)                        # newer, unused
    f.cert(29, "broken", "-----BEGIN CERTIFICATE-----\nnot base64 !!\n-----END CERTIFICATE-----", None)
    f.host(1, ["app.example.org"], cert=26, acl=1)
    f.host(2, ["direct.example.org"], cert=26, acl=1)
    f.host(3, ["dev.example.org"], cert=26, acl=1)
    f.host(4, ["public.example.org"], cert=26)
    f.host(5, ["lost.example.org"], cert=26, acl=1)
    f.host(6, ["Off.Example.org"], cert=0, enabled=False)
    f.host(7, ["broken.example.org"], cert=26, acl=1, online=False)
    f.host(8, ["other.example.net", "www.example.org"], cert=26, acl=1)
    f.host(9, ["hidden.example.org"], cert=99, acl=1)
    f.host(10, ["new.example.org"], cert=27, acl=1)
    f.host(11, ["ext.example.org"], cert=26, acl=1)
    return f


def adguard() -> FakeAdGuard:
    rw = [
        ("npm.example.org", NPM_IP, True),
        ("app.example.org", "npm.example.org", True),
        ("direct.example.org", NPM_IP, True),
        ("dev.example.org", "192.0.2.30", True),
        ("off.example.org", "npm.example.org", False),
        ("broken.example.org", "loop2.example.org", True),
        ("loop2.example.org", "broken.example.org", True),
        ("ext.example.org", "elsewhere.example.org", True),
        ("other.example.net", "npm.example.org", True),
        ("www.example.org", "npm.example.org", True),
        ("hidden.example.org", "npm.example.org", True),
        ("new.example.org", "npm.example.org", True),
        ("gone.example.org", "npm.example.org", True),
        ("db.example.org", "192.0.2.40", True),
        ("*.lab.example.org", "192.0.2.50", True),
    ]
    return FakeAdGuard(rewrites=[{"domain": d, "answer": a, "enabled": e} for d, a, e in rw])


# What this container resolves (DNS page)
RESOLVED = {
    "public.example.org": ("203.0.113.5",),
    "lost.example.org": (),
    "app.example.org": (NPM_IP,),
    "direct.example.org": (NPM_IP,),
    "dev.example.org": ("192.0.2.30",),
    "other.example.net": (NPM_IP,),
    "www.example.org": ("192.0.2.99",),          # differs from the chain: a second DNS instance lags behind
    "hidden.example.org": (NPM_IP,),
    "new.example.org": (NPM_IP,),
    "npm.example.org": (NPM_IP,),
    "broken.example.org": (),
    "off.example.org": (),
}

EXPECTED = {
    "app.example.org": "ok", "direct.example.org": "ip_direct", "dev.example.org": "bypass",
    "public.example.org": "public", "lost.example.org": "missing", "off.example.org": "disabled",
    "broken.example.org": "loop", "ext.example.org": "external", "other.example.net": "ok", "www.example.org": "ok",
    "hidden.example.org": "ok", "new.example.org": "ok",
}
EXPECTED_WITHOUT_HOST = {"npm.example.org": "target", "gone.example.org": "orphan", "db.example.org": "own",
                         "*.lab.example.org": "wildcard", "loop2.example.org": "loop"}
