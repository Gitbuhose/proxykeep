# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/lock.py and the pinned requirement files (no network: uv is not run here)."""

import re
import tomllib
from importlib import metadata
from pathlib import Path

import lock

ROOT = Path(__file__).resolve().parent.parent
LOCKS = ["requirements.txt", "requirements-build.txt", "requirements-dev.txt"]


def _name(req: str) -> str:
    return lock._canon(re.split(r"[<>=!~;\[ ]", req, maxsplit=1)[0])


def _blocks(path: Path) -> dict[str, list[str]]:
    """package -> its continuation lines (all of them must be hashes)"""
    blocks: dict[str, list[str]] = {}
    current = None
    for line in path.read_text().splitlines():
        m = lock._PIN.match(line)
        if m:
            current = lock._canon(m.group(1))
            blocks[current] = []
        elif current and line.startswith("    ") and not line.strip().startswith("#"):
            blocks[current].append(line.strip())
        elif not line.startswith("    "):
            current = None
    return blocks


def test_pins_parse_markers_and_continuations(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text(
        "# header\n"
        "Foo_Bar==1.2.3 \\\n    --hash=sha256:aa\n"
        "cffi==2.1.1 ; platform_python_implementation != 'PyPy' \\\n    --hash=sha256:bb\n"
        "    # via cryptography\n"
    )
    assert lock.pins(f) == {"foo-bar": "1.2.3", "cffi": "2.1.1"}


def test_verify_installed_reports_mismatch_and_missing(tmp_path, capsys):
    have = metadata.version("pytest")
    f = tmp_path / "r.txt"
    f.write_text(f"pytest=={have}\n")
    assert lock.verify_installed(f) == 0
    f.write_text("pytest==0.0.1\nno-such-package-proxykeep==1.0\n")
    assert lock.verify_installed(f) == 1
    out = capsys.readouterr().out
    assert "pytest: pinned 0.0.1" in out
    assert "no-such-package-proxykeep: pinned 1.0, installed None" in out


def test_verify_installed_refuses_an_empty_file(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("# nothing pinned\n")
    assert lock.verify_installed(f) == 1


def test_every_pin_has_hashes():
    for name in LOCKS:
        blocks = _blocks(ROOT / name)
        assert blocks, name
        for pkg, hashes in blocks.items():
            assert hashes, f"{name}: {pkg} has no hash"
            assert all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}( \\)?", h) for h in hashes), (name, pkg)


def test_runtime_lock_covers_pyproject():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wanted = project["dependencies"] + project["optional-dependencies"]["web"] \
        + project["optional-dependencies"]["mysql"]
    pinned = lock.pins(ROOT / "requirements.txt")
    assert {_name(r) for r in wanted} <= set(pinned)
    dev = {_name(r) for r in project["optional-dependencies"]["dev"]}
    assert not dev & set(pinned), "test tools must not end up in the image"


def test_dev_lock_has_the_runtime_versions():
    runtime = lock.pins(ROOT / "requirements.txt")
    dev = lock.pins(ROOT / "requirements-dev.txt")
    assert {k: dev.get(k) for k in runtime} == runtime


def test_build_lock_matches_build_system():
    requires = tomllib.loads((ROOT / "pyproject.toml").read_text())["build-system"]["requires"]
    assert {_name(r) for r in requires} == set(lock.pins(ROOT / "requirements-build.txt"))


def test_lock_files_reach_the_image():
    ignore = (ROOT / ".dockerignore").read_text().splitlines()
    assert "!requirements.txt" in ignore and "!requirements-build.txt" in ignore
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert dockerfile.count("--require-hashes") == 2
    assert dockerfile.count("--only-binary=:all:") == 2


def test_lock_python_matches_the_image():
    dockerfile = (ROOT / "Dockerfile").read_text()
    froms = re.findall(r"^FROM python:(\d+\.\d+)-slim", dockerfile, re.M)
    assert froms and set(froms) == {lock.PYTHON}
    for name in LOCKS:
        assert f"--python-version {lock.PYTHON}" in (ROOT / name).read_text().splitlines()[1], name
