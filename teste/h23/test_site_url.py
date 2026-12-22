"""Keep generated page URLs aligned with the published documentation link."""

import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_site_url_matches_public_documentation() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    config = yaml.safe_load((ROOT / "mkdocs.yml").read_text(encoding="utf-8"))
    published_url = project["project"]["urls"]["Documentation"]
    assert config["site_url"] == published_url
