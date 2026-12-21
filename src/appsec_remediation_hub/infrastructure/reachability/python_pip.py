"""Simple requirements.txt reachability heuristics."""

from __future__ import annotations

from pathlib import Path


def classify_package(manifest: Path, package_name: str) -> tuple[str, str]:
    if not manifest.exists():
        return ("unknown", "unknown")
    lowered = package_name.lower()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        normalized = line.strip().lower()
        if not normalized or normalized.startswith("#"):
            continue
        if normalized.startswith(lowered):
            role = "dev" if "dev" in manifest.name or "test" in manifest.name else "runtime"
            return ("direct", role)
    return ("transitive", "unknown")
