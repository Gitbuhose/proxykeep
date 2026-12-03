# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep site-specific values out of the repository.

The real values (domains, host names, addresses, names) and their placeholders live in a
local file that is never committed, mode 600:

    ~/.config/proxykeep/private.toml

    [replace]
    "<real domain>"   = "example.org"
    "<public address>" = "192.0.2.10"

Git hooks run `private.py check-staged` (pre-commit) and `private.py check-msg FILE`
(commit-msg) and refuse a commit that still contains a real value or a private IPv4
address (10/8, 172.16/12, 192.168/16). Documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) are always fine.

    python3 tools/private.py install-hooks     # once per clone

For text that is copied somewhere by hand (a log, an API answer):

    docker compose logs proxykeep | python3 tools/private.py filter

The tool needs nothing but the Python standard library, so it works before the project
is installed.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import tomllib

DEFAULT_PATH = os.path.expanduser("~/.config/proxykeep/private.toml")
PRIVATE_IPV4 = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])")
MIN_LEN = 4


class PrivateError(RuntimeError):
    pass


def load(path: str = DEFAULT_PATH) -> dict[str, str]:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise PrivateError(f"{path} not found; create it first (see CLAUDE.md)") from None
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise PrivateError(f"{path} has mode {stat.S_IMODE(st.st_mode):o}; run chmod 600 {path}")
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    table = {str(k): str(v) for k, v in (data.get("replace") or {}).items()}
    for k, v in table.items():
        if len(k) < MIN_LEN:
            raise PrivateError(f"value {v!r}: real values shorter than {MIN_LEN} characters are too "
                               f"likely to match by accident")
        if k.lower() == v.lower():
            raise PrivateError(f"placeholder for {v!r} equals the real value")
    return table


def _variants(real: str, placeholder: str) -> list[tuple[str, str]]:
    """The value as written and in upper and lower case."""
    out, seen = [], set()
    for a, b in ((real, placeholder), (real.upper(), placeholder.upper()),
                 (real.lower(), placeholder.lower())):
        if a not in seen:
            seen.add(a)
            out.append((a, b))
    return out


class Redactor:
    def __init__(self, table: dict[str, str]):
        pairs = []
        for real, ph in table.items():
            pairs += _variants(real, ph)
        pairs.sort(key=lambda p: -len(p[0]))   # longest first
        self._map = dict(pairs)
        self._re = re.compile("|".join(re.escape(a) for a, _ in pairs)) if pairs else None

    def apply(self, text: str) -> str:
        if self._re is None:
            return text
        return self._re.sub(lambda m: self._map[m.group(0)], text)

    def findings(self, text: str) -> list[str]:
        """What a commit must not contain: real values (named by their placeholder, never
        by the value itself) and private IPv4 addresses."""
        out = []
        if self._re is not None:
            out += sorted({f"real value of {self._map[m.group(0)]}" for m in self._re.finditer(text)})
        out += sorted({f"private IPv4 address {m.group(0)}" for m in PRIVATE_IPV4.finditer(text)})
        return out


def _git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def check_staged(red: Redactor) -> list[str]:
    problems = []
    names = [n for n in _git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR").split(b"\0") if n]
    for raw in names:
        name = raw.decode("utf-8", "surrogateescape")
        for f in red.findings(name):
            problems.append(f"{name}: file name contains {f}")
        try:
            content = _git("show", f":{name}").decode("utf-8", "replace")
        except subprocess.CalledProcessError:
            continue
        for lineno, line in enumerate(content.splitlines(), 1):
            for f in red.findings(line):
                problems.append(f"{name}:{lineno}: {f}")
    return problems


def install_hooks() -> None:
    hooks = _git("rev-parse", "--git-path", "hooks").decode().strip()
    os.makedirs(hooks, exist_ok=True)
    top = _git("rev-parse", "--show-toplevel").decode().strip()
    me = os.path.relpath(os.path.abspath(__file__), top)
    for name, cmd in (("pre-commit", f'exec python3 "{me}" check-staged'),
                      ("commit-msg", f'exec python3 "{me}" check-msg "$1"')):
        path = os.path.join(hooks, name)
        with open(path, "w") as fh:
            fh.write(f"#!/bin/sh\n# ProxyKeep: keep site-specific data out of the repository\n{cmd}\n")
        os.chmod(path, 0o755)  # noqa: S103 - git hooks must be executable
        print(f"installed {path}")


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("check-staged", "check-msg", "install-hooks", "filter"):
        print(__doc__)
        return 2
    if argv[0] == "install-hooks":
        install_hooks()
        return 0
    try:
        red = Redactor(load())
    except PrivateError as exc:
        print(f"private data check: {exc}", file=sys.stderr)
        return 1
    if argv[0] == "filter":
        for line in sys.stdin:
            sys.stdout.write(red.apply(line))
            sys.stdout.flush()
        return 0
    if argv[0] == "check-staged":
        problems = check_staged(red)
    else:
        with open(argv[1], encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        problems = [f"commit message: {f}" for f in red.findings(text)]
    if problems:
        print("Commit refused, site-specific data found:", file=sys.stderr)
        for p in problems[:50]:
            print(f"  {p}", file=sys.stderr)
        if len(problems) > 50:
            print(f"  ... and {len(problems) - 50} more", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
