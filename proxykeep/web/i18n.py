# SPDX-License-Identifier: GPL-3.0-or-later
"""Translations: one JSON file per language in web/locales/. The language comes from the
`pk_lang` cookie, otherwise from the browser's Accept-Language; English is the fallback."""

from __future__ import annotations

import json
from importlib import resources

LANGS = ("en", "de")
DEFAULT = "en"


class _Keep(dict):
    def __missing__(self, key):
        return "{" + key + "}"


class Translator:
    def __init__(self):
        folder = resources.files("proxykeep.web") / "locales"
        self.tables = {lang: json.loads((folder / f"{lang}.json").read_text(encoding="utf-8")) for lang in LANGS}

    def t(self, lang: str, key: str, **params) -> str:
        text = self.tables.get(lang, {}).get(key) or self.tables[DEFAULT].get(key) or key
        return text.format_map(_Keep(params)) if params else text


def pick_lang(cookie: str | None, accept_language: str | None) -> str:
    if cookie in LANGS:
        return cookie
    best, best_q = DEFAULT, -1.0
    for part in (accept_language or "").split(",")[:20]:
        bits = part.strip().split(";")
        code = bits[0].strip().lower().split("-")[0]
        q = 1.0
        for b in bits[1:]:
            b = b.strip()
            if b.startswith("q="):
                try:
                    q = float(b[2:])
                except ValueError:
                    q = 0.0
        if code in LANGS and q > best_q:
            best, best_q = code, q
    return best
