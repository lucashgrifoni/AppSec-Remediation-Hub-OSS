"""Run the checkout and regression suites together in a fresh local copy."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import mkdtemp

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "teste"


def workspace(*, ci: bool) -> Path:
    parent = TESTS / "execucoes" / ("ci" if ci else "local")
    if parent.resolve() != parent:
        raise ValueError("Test results must stay inside the checkout")
    parent.mkdir(parents=True, exist_ok=True)
    if ci:
        destination = parent / "run"
        destination.mkdir()
        return destination
    return Path(mkdtemp(dir=parent, prefix="r"))


def run(*, ci: bool) -> int:
    destination = workspace(ci=ci)
    print(f"Working copy: {destination.relative_to(ROOT)}", flush=True)
    suites = [ROOT / "tests", *sorted(TESTS.glob("h[0-9][0-9]"))]
    # Source distributions omit GitHub workflows and their checkout-only tests.
    if (ROOT / ".github").is_dir() or (TESTS / "workflows").is_dir():
        suites.append(TESTS / "workflows")
        for workflow in ("ci.yml", "release.yml"):
            shutil.copyfile(ROOT / ".github/workflows" / workflow, destination / workflow)
    for directory in [*suites, ROOT / "src", ROOT / "samples", ROOT / "playbooks", ROOT / "docs"]:
        shutil.copytree(
            directory,
            destination / directory.name,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"),
        )
    for name in ["pyproject.toml", "README.md", "mkdocs.yml"]:
        shutil.copyfile(ROOT / name, destination / name)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("ARH_", "COVERAGE_", "HYPOTHESIS_")) or key == "PYTEST_ADDOPTS":
            del env[key]
    for key in ("HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR", "XDG_CACHE_HOME"):
        env[key] = str(destination)
    env["PYTHONPATH"] = str(destination / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    subprocess.run(
        [sys.executable, str(TESTS / "prepare_suite.py")],
        cwd=destination,
        env=env,
        check=True,
    )
    command = [
        sys.executable,
        "-m",
        "pytest",
        *(suite.name for suite in suites),
        "--basetemp=t",
        "--cov=appsec_remediation_hub",
        "--cov-report=term-missing",
        "--cov-report=xml",
    ]
    return subprocess.run(command, cwd=destination, env=env, check=False).returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci", action="store_true", help="Use a fixed path in a fresh CI checkout")
    sys.exit(run(ci=parser.parse_args().ci))
