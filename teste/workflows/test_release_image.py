"""The privileged emulator setup must use a fixed image from the expected repository."""

import re
from pathlib import Path

import yaml


def test_release_pins_the_emulator_image() -> None:
    workflow = Path(__file__).resolve().parents[1] / "release.yml"
    release = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    steps = release["jobs"]["build"]["steps"]
    setup = [s for s in steps if s.get("uses", "").startswith("docker/setup-qemu-action@")]
    assert len(setup) == 1
    image = setup[0].get("with", {}).get("image", "")
    assert re.fullmatch(r"docker\.io/tonistiigi/binfmt@sha256:[a-f0-9]{64}", image), image
