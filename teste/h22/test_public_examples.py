"""Keep the published decision example and supplier fixture executable."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.bootstrap import build_service
from appsec_remediation_hub.interfaces.cli.app import app

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///examples.db")
    run("init")


def run(*args: str) -> str:
    result = CliRunner().invoke(app, list(args))
    assert result.exit_code == 0, result.output
    return result.output


def score_sample() -> None:
    sample = SAMPLES / "trivy.json"
    run("ingest", "file", "--source", "trivy", "--format", "json", "--path", str(sample))
    run("normalize", "--run", "latest")
    run("correlate")
    run("score")


@pytest.mark.usefixtures("workspace")
def test_openvex_example_keeps_the_statement_for_review() -> None:
    sample = SAMPLES / "openvex.json"
    assert sample.is_file()
    hub = build_service()
    delivery = hub.ingest_file("vex", "json", sample)
    hub.normalize_findings(delivery.id)
    (declaration,) = hub.declarations()
    assert declaration["product"] == "pkg:generic/demo-service@1.0.0"
    assert declaration["issuer"] == "Example Lab"
    assert declaration["justification"] == "vulnerable_code_not_present"
    assert declaration["review"] == "pending"
    assert not hub.correlate_findings()
    assert not hub.create_tasks()


@pytest.mark.usefixtures("workspace")
def test_published_json_matches_the_cli() -> None:
    guide = (ROOT / "docs/concepts/scoring.md").read_text(encoding="utf-8")
    assert "```json" in guide
    example = json.loads(guide.split("```json", 1)[1].split("```", 1)[0])
    score_sample()
    assert json.loads(run("ssvc", "explain", "FG-001", "--format", "json")) == example


@pytest.mark.usefixtures("workspace")
def test_example_tree_overrides_the_matching_path(monkeypatch: pytest.MonkeyPatch) -> None:
    policy = SAMPLES / "ssvc-tree.yml"
    assert policy.is_file()
    monkeypatch.setenv("ARH_SSVC_TREE_PATH", str(policy))
    score_sample()
    assessment = json.loads(run("ssvc", "explain", "FG-001", "--format", "json"))
    assert assessment["source"] == "custom-tree"
    assert assessment["decision"] == "attend"
