"""Check that each CLI invocation reads the configured workspace through the ports."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.bootstrap import build_service
from appsec_remediation_hub.domain.entities import FindingGroup
from appsec_remediation_hub.domain.enums import (
    Category,
    EvidenceConfidence,
    ExceptionDecisionType,
    GroupStatus,
)
from appsec_remediation_hub.interfaces.cli.app import app


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///queries.db")
    hub = build_service()
    hub.init_workspace()
    hub.store.add_group(
        FindingGroup(
            id="FG-001",
            title="Review",
            category=Category.SCA,
            status=GroupStatus.OPEN,
            fingerprint="sample",
        )
    )
    hub.create_tasks()
    return tmp_path


def invoke(*args: str, code: int = 0) -> str:
    result = CliRunner().invoke(app, list(args))
    assert result.exit_code == code, result.output
    return result.output


def test_explanations_and_filters_use_the_selected_workspace(workspace: Path) -> None:
    assert json.loads(invoke("groups", "show", "FG-001"))["title"] == "Review"
    assert "not been scored" in invoke("groups", "explain-score", "FG-001")
    assessment = json.loads(invoke("ssvc", "explain", "FG-001", "--format", "json"))
    assert assessment["decision"] == "track"
    assert assessment["source"] == "builtin"
    assert "exploitation=none" in invoke("ssvc", "explain", "FG-001")
    assert "TASK-001" in invoke("tasks", "list")
    assert "TASK-001" not in invoke("tasks", "list", "--owner", "other")
    assert "TASK-001" not in invoke("tasks", "list", "--priority", "high")
    assert "unknown group" in invoke("ssvc", "explain", "missing", code=2)
    assert "unknown task" in invoke("tasks", "show", "missing", code=2)
    assert not (workspace / ".arh").exists()


def test_evidence_and_validation_survive_service_reconstruction(workspace: Path) -> None:
    proof = workspace / "proof.txt"
    proof.write_text("reviewed", encoding="utf-8")
    build_service().attach_evidence("TASK-001", "check", proof, EvidenceConfidence.HIGH)
    assert "check" in invoke("evidence", "list", "--task", "TASK-001")
    assert "check" not in invoke("evidence", "list", "--task", "unrelated")
    assert "Validated" in invoke("tasks", "validate", "TASK-001")
    assert "withdrawn" in invoke(
        "tasks",
        "withdraw-validation",
        "TASK-001",
        "--actor",
        "reviewer",
        "--reason",
        "recheck",
    )
    invoke("tasks", "close", "TASK-001", code=2)
    assert json.loads(invoke("tasks", "show", "TASK-001"))["status"] == "in_progress"


def test_exception_filter_remains_bound_to_the_workspace(workspace: Path) -> None:
    build_service().request_exception(
        "FG-001",
        ExceptionDecisionType.RISK_ACCEPTED,
        datetime.now(UTC) + timedelta(days=20),
        "sample",
        "owner",
    )
    assert "requested" in invoke("exceptions", "list", "--expiring-days", "30")
    assert "requested" not in invoke("exceptions", "list", "--expiring-days", "1")
