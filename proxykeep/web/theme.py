# SPDX-License-Identifier: GPL-3.0-or-later
"""Look of the pages: three themes, chosen per browser with the `pk_theme` cookie.

- blueprint: light, navy and blue on a fine grid; the overview draws the way of a request
- vault: dark, graphite and brass, the menu in a side bar; the certificate as a ring
- stamp: white, black and one signal orange, heavy rules and big figures

Only the stylesheet and a few blocks of the overview differ; every page works in each."""

from __future__ import annotations

THEMES = ("blueprint", "vault", "stamp")
DEFAULT = "blueprint"
DARK = frozenset({"vault"})


def pick_theme(cookie: str | None) -> str:
    return cookie if cookie in THEMES else DEFAULT
