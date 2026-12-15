# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/lock.py and the pinned requirement files (no network: uv is not run here)."""

import re
import tomllib
from pathlib import Path

import pytest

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
        f"Foo_Bar==1.2.3 \\\n    --hash=sha256:{'a' * 64}\n"
        f"cffi==2.1.1 ; platform_python_implementation != 'PyPy' \\\n    --hash=sha256:{'b' * 64}\n"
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
    """Every pip call in the image (also pip3, python -m pip) either checks hashes, builds only
    the own wheel, or uses no index."""
    calls = [c.strip() for run in _dockerfile_runs() for c in run[4:].split("&&")]
    calls = [c for c in calls if re.search(r"\bpip\d*(\.\d+)?\b", c)]
    assert len(calls) >= 5
    for call in calls:
        words = call.split()
        at = next(i for i, w in enumerate(words) if re.fullmatch(r"pip\d*(\.\d+)?", w))
        assert words[:at] in ([], ["python", "-m"]) and words[at] == "pip", call   # one spelling only
        sub = words[at + 1]
        if sub == "check":
            continue
        if "--require-hashes" in words:
            assert sub in ("install", "download") and "--only-binary=:all:" in words, call
        elif sub == "wheel":
            assert {"--no-deps", "--no-build-isolation"} <= set(words), call
        else:
            assert sub == "install" and "--no-index" in words, call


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


DIGEST = r"@sha256:[0-9a-f]{64}"


def test_images_in_ci_pinned_by_digest():
    jobs = _workflow()["jobs"]
    services = {name: svc["image"] for job in jobs.values() for name, svc in job.get("services", {}).items()}
    assert set(services) == {"mysql", "npm", "adguard"}
    assert re.fullmatch(r"mysql:8\.4" + DIGEST, services["mysql"])
    assert re.fullmatch(r"adguard/adguardhome:v1\.0\.2" + DIGEST, services["adguard"])
    assert re.fullmatch(r"jc21/nginx-proxy-manager:2\.17\.1" + DIGEST, services["npm"])
    steps = {s["uses"].split("@")[0]: s.get("with", {}) for s in jobs["image"]["steps"]
             if s.get("uses", "").startswith("docker/setup-")}
    assert re.fullmatch(r"docker\.io/tonistiigi/binfmt:latest" + DIGEST, steps["docker/setup-qemu-action"]["image"])
    assert re.fullmatch(r"image=moby/buildkit:buildx-stable-1" + DIGEST,
                        steps["docker/setup-buildx-action"]["driver-opts"])
    pushes = [s["with"] for s in jobs["image"]["steps"] if s.get("id") == "push"]
    assert len(pushes) == 1
    assert re.fullmatch(r"generator=docker\.io/docker/buildkit-syft-scanner:stable-1" + DIGEST, pushes[0]["sbom"])


def test_ci_installs_from_the_locks():
    text = WORKFLOW.read_text()
    assert text.count("pip install --require-hashes --only-binary=:all: -r requirements-dev.txt") == 5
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


def _workflow() -> dict:
    import yaml
    return yaml.safe_load(WORKFLOW.read_text())


def test_workflow_is_valid_yaml():
    """': ' in a plain value starts a mapping and breaks the whole workflow (it did once:
    `run: pip install ... --only-binary=:all: -r ...`, the run had no jobs)."""
    jobs = _workflow()["jobs"]
    assert set(jobs) == {"lint", "test-sqlite", "receiver", "test-mysql", "npm-live", "image"}


ALLOWED_PIP = [
    r"pip install --require-hashes --only-binary=:all: -r requirements-dev\.txt( -r requirements-build\.txt)?",
    r"pip install --no-deps --no-build-isolation -e \.",
]
RANGES = 'pip install -e ".[web,mysql,dev]"'


def test_every_pip_install_in_ci_is_allowed():
    seen_ranges = 0
    for job in _workflow()["jobs"].values():
        for step in job.get("steps", []):
            for line in str(step.get("run", "")).splitlines():
                line = line.strip()
                if not re.search(r"\bpip\d*\b", line):
                    continue
                if line == RANGES:      # 3.12-3.14: the version ranges, on purpose
                    assert step.get("if") == "matrix.python != '3.15'", step
                    seen_ranges += 1
                    continue
                assert any(re.fullmatch(a, line) for a in ALLOWED_PIP), line
    assert seen_ranges == 1


def test_entries_refuse_other_forms(tmp_path):
    f = tmp_path / "r.txt"
    for bad in (f"six==1.17.0 --hash=sha256:{'a' * 64}\n", "six==1.17.0  # pinned by hand\n",
                "six>=1.17\n", "-r other.txt\n"):
        f.write_text("# header\n" + bad)
        with pytest.raises(lock.LockError, match=r"^r\.txt:2: "):
            lock.entries(f)
    f.write_text(f"\n# c\nsix==1.17.0 \\\n    --hash=sha256:{'a' * 64}\n    # via x\n")
    assert lock.entries(f) == [("six", "1.17.0", None, ["a" * 64])]


def test_pypi_errors_are_one_line(monkeypatch):
    from urllib.error import HTTPError, URLError

    def missing(url, timeout):
        raise HTTPError(url, 404, "not found", {}, None)

    monkeypatch.setattr(lock, "urlopen", missing)
    with pytest.raises(lock.LockError, match=r"^six==0\.0\.0: not found on PyPI$"):
        lock._pypi_hashes("six", "0.0.0", pause=0)
    calls = []

    def down(url, timeout):
        calls.append(url)
        raise URLError("down")

    monkeypatch.setattr(lock, "urlopen", down)
    with pytest.raises(lock.LockError, match=r"^six==1\.17\.0: PyPI not reachable \(URLError, 3 attempts\)$"):
        lock._pypi_hashes("six", "1.17.0", attempts=3, pause=0)
    assert len(calls) == 3


def test_tags_publish_only_commits_in_main():
    """A tag on a commit outside main would otherwise publish an image of unreviewed code."""
    steps = _workflow()["jobs"]["image"]["steps"]
    names = [s.get("name", s.get("uses", "")) for s in steps]
    check = names.index("A version tag publishes only a commit that is in main")
    login = next(i for i, s in enumerate(steps) if s.get("uses", "").startswith("docker/login-action@"))
    assert check < login
    step = steps[check]
    assert step["if"] == "startsWith(github.ref, 'refs/tags/')"
    assert "compare/main...$GITHUB_SHA" in step["run"] and "exit 1" in step["run"]


@pytest.mark.parametrize(("status", "ok"), [("identical", True), ("behind", True), ("ahead", False),
                                             ("diverged", False)])
def test_tag_step_logic(tmp_path, status, ok):
    """Run the step's script with a stand-in `gh` that answers the compare status."""
    import subprocess
    step = next(s for s in _workflow()["jobs"]["image"]["steps"]
                if s.get("name") == "A version tag publishes only a commit that is in main")
    gh = tmp_path / "gh"
    gh.write_text(f"#!/bin/sh\necho {status}\n")
    gh.chmod(0o755)
    r = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True,
                       env={"PATH": f"{tmp_path}:/usr/bin:/bin", "GITHUB_REPOSITORY": "gitbuhose/proxykeep",
                            "GITHUB_SHA": "0" * 40})
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
