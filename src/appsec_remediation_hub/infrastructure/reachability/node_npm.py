"""Simple package-lock reachability heuristics."""

from __future__ import annotations

import json
from pathlib import Path


def classify_package(lockfile: Path, package_name: str) -> tuple[str, str]:
    if not lockfile.exists():
        return ("unknown", "unknown")
    document = json.loads(lockfile.read_text(encoding="utf-8"))
    root = document.get("packages", {}).get("", {})
    dependencies = root.get("dependencies", {})
    dev_dependencies = root.get("devDependencies", {})
    if package_name in dependencies:
        return ("direct", "runtime")
    if package_name in dev_dependencies:
        return ("direct", "dev")
    return ("transitive", "unknown")
