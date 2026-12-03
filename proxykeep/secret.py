# SPDX-License-Identifier: GPL-3.0-or-later
"""A private key on its way from the form to NPM.

The text sits in this wrapper so it shows up nowhere by accident: repr() and str() say
"<redacted>", so a log line, an f-string or a traceback that prints local variables never
contains it. Python cannot overwrite a string, so the key lives in the process memory
until the request is done – never in the database, a log, a file or an answer.
"""

from __future__ import annotations


class Secret:
    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__

    def __reduce__(self):                    # never pickled (e.g. into a cache)
        raise TypeError("a Secret cannot be pickled")
