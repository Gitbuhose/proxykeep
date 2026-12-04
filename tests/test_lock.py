# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/lock.py and the pinned requirement files (no network: uv is not run here)."""

import re
import tomllib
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


def test_entries_keep_markers_and_hashes(tmp_path):
    f = tmp_path / "r.txt"
    a, b = "a" * 64, "b" * 64
    f.write_text(
        f"idna==3.21 \\\n    --hash=sha256:{a} \\\n    --hash=sha256:{b}\n"
        f"cffi==2.1.1 ; platform_python_implementation != 'PyPy' \\\n    --hash=sha256:{a}\n"
    )
    assert lock.entries(f) == [("idna", "3.21", None, [a, b]),
                               ("cffi", "2.1.1", "platform_python_implementation != 'PyPy'", [a])]


def _evaluate(marker):
    return {"win": False, "linux": True}[marker]


def test_compare_reports_mismatch_missing_and_extra():
    wanted = [("idna", "3.21", None, []), ("anyio", "4.16.0", None, [])]
    installed = {"idna": "3.20", "proxykeep": "0.1.0", "pip": "26.0", "six": "1.17.0"}
    assert lock.compare(wanted, installed) == [
        "anyio: pinned 4.16.0, installed None",
        "idna: pinned 3.21, installed 3.20",
        "six: installed 1.17.0, not pinned",
    ]
    assert lock.compare(wanted, {"idna": "3.21", "anyio": "4.16.0", "pip": "1"}) == []


def test_compare_evaluates_markers():
    wanted = [("colorama", "0.4.6", "win", []), ("cffi", "2.1.1", "linux", [])]
    assert lock.compare(wanted, {"cffi": "2.1.1"}, evaluate=_evaluate) == []
    # a pin whose marker is false here must not be installed either
    assert lock.compare(wanted, {"cffi": "2.1.1", "colorama": "0.4.6"}, evaluate=_evaluate) == [
        "colorama: installed 0.4.6, not pinned"]
    assert lock.compare(wanted, {"cffi": "2.1.1"}) == [
        "colorama: marker 'win' cannot be evaluated here", "cffi: marker 'linux' cannot be evaluated here"]


def test_compare_refuses_two_pins_for_one_platform():
    wanted = [("idna", "3.20", "linux", []), ("idna", "3.21", None, [])]
    assert lock.compare(wanted, {"idna": "3.21"}, evaluate=_evaluate) == [
        "idna: pinned twice for this platform (3.20, 3.21)", "idna: pinned 3.20, installed 3.21"]
    wanted = [("idna", "3.20", "win", []), ("idna", "3.21", None, [])]
    assert lock.compare(wanted, {"idna": "3.21"}, evaluate=_evaluate) == []


def test_verify_installed_refuses_an_empty_file(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("# nothing pinned\n")
    assert lock.verify_installed(f) == 1


def test_marker_evaluator_works_here():
    evaluate = lock._marker_evaluator()
    assert evaluate is not None
    assert evaluate("platform_python_implementation != 'PyPy'") is True
    assert evaluate("sys_platform == 'win32'") is False


def test_hash_problems(tmp_path):
    good, other = "a" * 64, "c" * 64
    f = tmp_path / "requirements.txt"
    f.write_text(f"idna==3.21 \\\n    --hash=sha256:{good}\n"
                 f"six==1.17.0 \\\n    --hash=sha256:{good} \\\n    --hash=sha256:{other}\n"
                 "nohash==1.0\n")
    calls = []

    def fetch(name, version):
        calls.append((name, version))
        return {good}

    assert lock.hash_problems([f, f], fetch) == [
        f"requirements.txt: six==1.17.0: sha256:{other} is no file of this release",
        "requirements.txt: nohash==1.0 has no hash",
        f"requirements.txt: six==1.17.0: sha256:{other} is no file of this release",
        "requirements.txt: nohash==1.0 has no hash",
    ]
    assert calls == [("idna", "3.21"), ("six", "1.17.0")]   # each release asked once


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
    assert "!requirements-dev.txt" not in ignore


def _dockerfile_runs() -> list[str]:
    text = (ROOT / "Dockerfile").read_text().replace("\\\n", " ")
    return [line for line in text.splitlines() if line.startswith("RUN ")]


def test_dockerfile_installs_nothing_unchecked():
    """Every pip call in the image either checks hashes, or uses no index and no dependencies."""
    calls = [c for run in _dockerfile_runs() for c in run[4:].split("&&") if c.strip().startswith("pip ")]
    assert len(calls) >= 4
    for call in calls:
        words = call.split()
        if words[1] in ("check",):
            continue
        if "--require-hashes" in words:
            assert "--only-binary=:all:" in words, call
        elif words[1] == "wheel":
            assert {"--no-deps", "--no-build-isolation"} <= set(words), call
        else:
            assert "--no-index" in words, call


def test_base_image_pinned_by_digest():
    froms = re.findall(r"^FROM (\S+)", (ROOT / "Dockerfile").read_text(), re.M)
    assert len(froms) == 2
    assert all(re.fullmatch(r"python:\d+\.\d+-slim@sha256:[0-9a-f]{64}", f) for f in froms), froms
    assert len(set(froms)) == 1


WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def test_actions_pinned_by_sha_with_version():
    uses = re.findall(r"uses: (\S+)(.*)", WORKFLOW.read_text())
    assert uses
    for ref, rest in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.fullmatch(r"\s+# v\d+\.\d+\.\d+", rest), (ref, rest)


def test_images_in_ci_pinned_by_digest():
    text = WORKFLOW.read_text()
    images = re.findall(r"^\s+image: (\S+)", text, re.M)
    images += re.findall(r"image=(\S+)", text) + re.findall(r"generator=(\S+)", text)
    assert len(images) >= 5     # mysql, npm, binfmt, buildkit, sbom scanner
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", i) for i in images), images


def test_ci_installs_from_the_locks():
    text = WORKFLOW.read_text()
    assert text.count("pip install --require-hashes --only-binary=:all: -r requirements-dev.txt") == 4
    assert "python tools/lock.py check" in text and "python tools/lock.py verify-hashes" in text
    assert "lock.py verify-installed /tmp/requirements.txt" in text
    checkouts = text.count("uses: actions/checkout@")
    assert text.count("persist-credentials: false") == checkouts > 0


def test_lock_python_matches_the_image():
    dockerfile = (ROOT / "Dockerfile").read_text()
    froms = re.findall(r"^FROM python:(\d+\.\d+)-slim", dockerfile, re.M)
    assert froms and set(froms) == {lock.PYTHON}
    for name in LOCKS:
        assert f"--python-version {lock.PYTHON}" in (ROOT / name).read_text().splitlines()[1], name


def test_one_line_run_steps_are_valid_yaml():
    """': ' inside a plain one-line `run:` value starts a mapping and breaks the whole workflow
    (it did once: `--only-binary=:all: -r ...`, the run had no jobs)."""
    for line in WORKFLOW.read_text().splitlines():
        m = re.match(r"\s*(?:- )?run: (.*)$", line)
        if m and not m.group(1).startswith(("|", ">", "'", '"')):
            assert ": " not in m.group(1) and not m.group(1).endswith(":"), line
