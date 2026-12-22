"""Check an isolated test copy byte for byte against the checkout before collection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

DEST = Path.cwd().resolve()
TEST_ROOT = Path(__file__).resolve().parent


def snapshot(source: Path, target: Path) -> dict[str, str]:
    copied = {path.relative_to(target) for path in target.rglob("*.py")}
    original = {path.relative_to(source) for path in source.rglob("*.py")}
    if not original or copied != original:
        raise ValueError(f"Review file selection for {target.name}")
    hashes = {}
    for name in sorted(original):
        src, dst = source / name, target / name
        if not dst.resolve().is_relative_to(DEST) or dst.samefile(src):
            raise ValueError("Tests must use isolated copies")
        data = dst.read_bytes()
        if data != src.read_bytes():
            raise ValueError(f"Copy differs from {src}")
        hashes[dst.relative_to(DEST).as_posix()] = hashlib.sha256(data).hexdigest()
    return hashes


def main() -> None:
    if DEST.parent.parent != TEST_ROOT / "execucoes":
        raise ValueError("Run only from teste/execucoes/<activity>/<run>")
    suites = [TEST_ROOT.parent / "tests", *sorted(TEST_ROOT.glob("h[0-9][0-9]"))]
    if len(suites) < 2:
        raise ValueError("Missing regression suites")
    if (TEST_ROOT / "workflows").is_dir():
        suites.append(TEST_ROOT / "workflows")
    inventory = {}
    for suite in suites:
        inventory.update(snapshot(suite, DEST / suite.name))
    Path("suite-inputs.json").write_text(json.dumps(inventory, indent=2), encoding="utf-8")
    print(f"Verified {len(inventory)} Python files in {len(suites)} suites")


if __name__ == "__main__":
    main()
