# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned, hash-checked dependency files for the image and CI.

    requirements.txt        runtime packages of the image (extras web, mysql)
    requirements-build.txt  build backend for ProxyKeep's own wheel (from requirements-build.in)
    requirements-dev.txt    runtime + test tools, for the CI jobs on the image's Python

All three are made by `uv pip compile --universal --generate-hashes` for the Python version of
the image. The commands are written into the file headers; whether Dependabot can redo them is
not measured yet (if its first pull request fails, run `update` by hand).

    python tools/lock.py update            # after a change in pyproject.toml; keeps existing pins
    python tools/lock.py update --upgrade  # newest allowed versions
    python tools/lock.py check             # CI: the files match pyproject.toml (reads PyPI)
    python tools/lock.py verify-hashes     # CI: every hash belongs to a file of that release
    python tools/lock.py verify-installed [requirements.txt]
                                           # the running Python has the pins and nothing else

`update` and `check` need `uv` (it is in requirements-dev.txt). `verify-installed` and
`verify-hashes` use only the standard library, so `verify-installed` also runs inside the image.

`check` compiles again and compares the whole text. It cannot see a changed or added hash: uv
keeps the hashes of an existing file (measured). Fresh hashes are no way out, because they change
whenever a project adds a wheel to a release that is already pinned. `verify-hashes` closes that
gap: each hash in the files must be the SHA-256 of a file PyPI lists for exactly that version.
`pip --require-hashes` then refuses any download that matches none of them. `check` can turn red
without a change in the repository if PyPI withdraws a pinned version.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from importlib import metadata
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
PYTHON = "3.15"   # the image's Python (Dockerfile)
COMMON = ["--universal", "--python-version", PYTHON, "--generate-hashes", "--quiet"]

# (output, command arguments after "uv pip compile"), in dependency order
LOCKS: list[tuple[str, list[str]]] = [
    ("requirements.txt", ["pyproject.toml", "--extra", "web", "--extra", "mysql"]),
    ("requirements-build.txt", ["requirements-build.in"]),
    ("requirements-dev.txt", ["pyproject.toml", "--extra", "web", "--extra", "mysql", "--extra", "dev",
                              "--constraint", "requirements.txt"]),
]
INPUTS = ["pyproject.toml", "requirements-build.in"]


def _uv() -> str:
    uv = shutil.which("uv")
    if uv is None:
        sys.exit("uv not found: pip install --require-hashes -r requirements-dev.txt")
    return uv


def _compile(where: Path, upgrade: bool) -> None:
    uv = _uv()
    for out, args in LOCKS:
        cmd = [uv, "pip", "compile", *args, *COMMON, "--output-file", out]
        if upgrade:
            cmd.append("--upgrade")
        subprocess.run(cmd, cwd=where, check=True)


def update(upgrade: bool) -> int:
    _compile(ROOT, upgrade)
    return 0


def check() -> int:
    """Compile again in a scratch copy (existing pins are preferences) and compare."""
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        for name in INPUTS + [out for out, _ in LOCKS]:
            src = ROOT / name
            if not src.is_file():
                print(f"missing: {name}  (run: python tools/lock.py update)")
                return 1
            shutil.copy2(src, scratch / name)
        _compile(scratch, upgrade=False)
        differ = False
        for out, _ in LOCKS:
            old = (ROOT / out).read_text().splitlines(keepends=True)
            new = (scratch / out).read_text().splitlines(keepends=True)
            if old != new:
                differ = True
                sys.stdout.writelines(difflib.unified_diff(old, new, f"a/{out}", f"b/{out}"))
    if differ:
        print("\nThe lock files do not match pyproject.toml: run python tools/lock.py update")
        return 1
    print("lock files up to date")
    return 0


_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)\s*(?:;\s*([^\\]*?))?\s*(?:\\)?$")
_HASH = re.compile(r"^\s+--hash=sha256:([0-9a-f]{64})\s*(?:\\)?$")

# installed in the image besides the pins: ProxyKeep itself and the base image's pip
ALLOWED_EXTRA = ("proxykeep", "pip")


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


class LockError(Exception):
    pass


def entries(path: Path) -> list[tuple[str, str, str | None, list[str]]]:
    """(name, version, marker or None, hashes) for every pin, in file order. Any other line
    than a comment, a blank line, a pin or a hash below a pin is refused, so a pin written in
    another form cannot slip past the checks."""
    found: list[tuple[str, str, str | None, list[str]]] = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _PIN.match(line)
        if m:
            found.append((_canon(m.group(1)), m.group(2), m.group(3) or None, []))
            continue
        h = _HASH.match(line)
        if h and found:
            found[-1][3].append(h.group(1))
            continue
        raise LockError(f"{path.name}:{number}: not a pin, hash or comment: {line.strip()[:80]}")
    return found


def pins(path: Path) -> dict[str, str]:
    """name -> version, markers ignored (for comparing files)."""
    return {name: version for name, version, _, _ in entries(path)}


def _marker_evaluator():
    try:
        from packaging.markers import Marker
    except ImportError:
        try:
            from pip._vendor.packaging.markers import Marker
        except ImportError:
            return None
    return lambda text: Marker(text).evaluate()


def compare(wanted: list[tuple[str, str, str | None, list[str]]], installed: dict[str, str],
            allowed_extra=ALLOWED_EXTRA, evaluate=None) -> list[str]:
    """Problems between the pins that apply here and what is installed."""
    problems: list[str] = []
    applies: dict[str, str] = {}
    unknown: set[str] = set()
    for name, version, marker, _ in wanted:
        if marker is not None:
            if evaluate is None:
                problems.append(f"{name}: marker '{marker}' cannot be evaluated here")
                unknown.add(name)
                continue
            if not evaluate(marker):
                continue
        if name in applies and applies[name] != version:
            problems.append(f"{name}: pinned twice for this platform ({applies[name]}, {version})")
            continue
        applies[name] = version
    for name, version in sorted(applies.items()):
        have = installed.get(name)
        if have != version:
            problems.append(f"{name}: pinned {version}, installed {have}")
    for name in sorted(set(installed) - set(applies) - unknown - {_canon(n) for n in allowed_extra}):
        problems.append(f"{name}: installed {installed[name]}, not pinned")
    return problems


def installed_distributions() -> dict[str, str]:
    found: dict[str, str] = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        if name:
            found[_canon(name)] = dist.version
    return found


def verify_installed(path: Path) -> int:
    try:
        wanted = entries(path)
    except LockError as exc:
        print(exc)
        return 1
    if not wanted:
        print(f"no pins found in {path}")
        return 1
    problems = compare(wanted, installed_distributions(), evaluate=_marker_evaluator())
    if problems:
        print("\n".join(problems))
        return 1
    print(f"installed packages match {path.name} (plus {', '.join(ALLOWED_EXTRA)})")
    return 0


def _pypi_hashes(name: str, version: str, attempts: int = 3, pause: float = 5.0) -> set[str]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    for attempt in range(1, attempts + 1):
        try:
            with urlopen(url, timeout=30) as response:   # noqa: S310 - fixed https URL
                data = json.load(response)
            return {f["digests"]["sha256"] for f in data.get("urls", [])}
        except HTTPError as exc:
            if exc.code == 404:
                raise LockError(f"{name}=={version}: not found on PyPI") from None
            error = f"HTTP {exc.code}"
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            error = type(exc).__name__
        if attempt < attempts:
            time.sleep(pause)
    raise LockError(f"{name}=={version}: PyPI not reachable ({error}, {attempts} attempts)")


def hash_problems(files: list[Path], fetch=_pypi_hashes) -> list[str]:
    problems: list[str] = []
    seen: dict[tuple[str, str], set[str]] = {}
    for path in files:
        for name, version, _, hashes in entries(path):
            if not hashes:
                problems.append(f"{path.name}: {name}=={version} has no hash")
                continue
            key = (name, version)
            if key not in seen:
                seen[key] = fetch(name, version)
            for h in hashes:
                if h not in seen[key]:
                    problems.append(f"{path.name}: {name}=={version}: sha256:{h} is no file of this release")
    return problems


def verify_hashes() -> int:
    try:
        problems = hash_problems([ROOT / out for out, _ in LOCKS])
    except LockError as exc:
        print(exc)
        return 1
    if problems:
        print("\n".join(problems))
        return 1
    print("every hash belongs to a file of its pinned release on PyPI")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    up = sub.add_parser("update", help="compile the lock files")
    up.add_argument("--upgrade", action="store_true", help="newest allowed versions")
    sub.add_parser("check", help="lock files match pyproject.toml")
    sub.add_parser("verify-hashes", help="every hash belongs to its release on PyPI")
    vi = sub.add_parser("verify-installed", help="installed versions match a lock file")
    vi.add_argument("file", nargs="?", default=str(ROOT / "requirements.txt"))
    args = parser.parse_args(argv)
    if args.cmd == "update":
        return update(args.upgrade)
    if args.cmd == "check":
        return check()
    if args.cmd == "verify-hashes":
        return verify_hashes()
    return verify_installed(Path(args.file))


if __name__ == "__main__":
    sys.exit(main())
