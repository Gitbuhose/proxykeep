# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned, hash-checked dependency files for the image and CI.

    requirements.txt        runtime packages of the image (extras web, mysql)
    requirements-build.txt  build backend for ProxyKeep's own wheel (from requirements-build.in)
    requirements-dev.txt    runtime + test tools, for the CI jobs on the image's Python

All three are made by `uv pip compile --universal --generate-hashes` for the Python version of
the image. The commands are written into the file headers, so Dependabot can redo them.

    python tools/lock.py update            # after a change in pyproject.toml; keeps existing pins
    python tools/lock.py update --upgrade  # newest allowed versions
    python tools/lock.py check             # CI: the files match pyproject.toml (no network writes)
    python tools/lock.py verify-installed [requirements.txt]
                                           # the running Python has exactly the pinned versions

`update` and `check` need `uv` (it is in requirements-dev.txt). `verify-installed` uses only the
standard library, so it also runs inside the image.

`check` compares the package set and the versions. It does not re-check the hashes: uv keeps the
hashes of an existing file (measured), and fresh ones would change whenever a project adds a
wheel to a release that is already pinned. The hashes are enforced where they matter, by
`pip --require-hashes` in the image build and in CI, which refuses a file that does not match.
"""

from __future__ import annotations

import argparse
import difflib
import re
import shutil
import subprocess
import sys
import tempfile
from importlib import metadata
from pathlib import Path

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


_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(path: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in path.read_text().splitlines():
        m = _PIN.match(line)
        if m:
            found[_canon(m.group(1))] = m.group(2)
    return found


def verify_installed(path: Path) -> int:
    wanted = pins(path)
    if not wanted:
        print(f"no pins found in {path}")
        return 1
    bad = []
    for name, version in sorted(wanted.items()):
        try:
            have = metadata.version(name)
        except metadata.PackageNotFoundError:
            have = None
        if have != version:
            bad.append(f"{name}: pinned {version}, installed {have}")
    if bad:
        print("\n".join(bad))
        return 1
    print(f"{len(wanted)} packages match {path.name}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    up = sub.add_parser("update", help="compile the lock files")
    up.add_argument("--upgrade", action="store_true", help="newest allowed versions")
    sub.add_parser("check", help="lock files match pyproject.toml")
    vi = sub.add_parser("verify-installed", help="installed versions match a lock file")
    vi.add_argument("file", nargs="?", default=str(ROOT / "requirements.txt"))
    args = parser.parse_args(argv)
    if args.cmd == "update":
        return update(args.upgrade)
    if args.cmd == "check":
        return check()
    return verify_installed(Path(args.file))


if __name__ == "__main__":
    sys.exit(main())
