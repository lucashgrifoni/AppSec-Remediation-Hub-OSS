"""Reconcile group IDs, classifications, ordering and counts across report formats."""

import csv
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import ExceptionRecord, FindingGroup
from appsec_remediation_hub.domain.enums import (
    Category,
    ExceptionDecisionType,
    ExceptionStatus,
    GroupStatus,
    PriorityClass,
)
from appsec_remediation_hub.domain.reporting import RiskSnapshot
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.cli.app import app


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///test.db")
    service = AppService(Settings())
    service.init_workspace()
    return service


def group(name: str, state: GroupStatus) -> FindingGroup:
    return FindingGroup(
        id=name,
        title=f"Café {name}",
        status=state,
        category=Category.SCA,
        fingerprint=name,
        priority_class=PriorityClass.CRITICAL_NOW,
    )


def test_only_closed_is_zero_active(hub: AppService) -> None:
    hub.store.add_group(group("closed", GroupStatus.CLOSED))
    report = hub.render_risk_report()
    assert "- Active groups: 0" in report
    assert "- Critical Now groups: 0" in report
    assert "Café closed" not in report
    assert "- Closed groups: 1" in report


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_acceptance_expires_at_the_exact_cutoff(offset: int) -> None:
    deadline = datetime(2026, 6, 30, tzinfo=UTC)
    record = ExceptionRecord(
        id="EX",
        group_id="FG",
        decision_type=ExceptionDecisionType.RISK_ACCEPTED,
        status=ExceptionStatus.APPROVED,
        requested_by="owner",
        approver="reviewer",
        reason="time limited",
        compensating_control="temporary control",
        expires_at=deadline,
    )
    snapshot = RiskSnapshot.capture(
        [group("FG", GroupStatus.ACCEPTED_RISK)],
        [],
        [record],
        deadline + timedelta(seconds=offset),
    )
    assert snapshot.active_exceptions == (["EX"] if offset < 0 else [])
    assert snapshot.population["accepted_risk"] == ([] if offset >= 0 else ["FG"])
    assert snapshot.population["inconsistent"] == ([] if offset < 0 else ["FG"])
    incomplete = RiskSnapshot.capture(
        [group("FG", GroupStatus.ACCEPTED_RISK)],
        [],
        [record.model_copy(update={"compensating_control": None})],
        deadline - timedelta(seconds=1),
    )
    assert not incomplete.active_exceptions
    assert incomplete.population["inconsistent"] == ["FG"]


def test_gaps_are_visible_and_do_not_hide_work(hub: AppService) -> None:
    item = group("FG", GroupStatus.OPEN)
    item.owner = ""
    hub.store.add_group(item)
    result = json.loads(hub.generate_report("json", Path("gaps.json")).read_text(encoding="utf-8"))
    assert result["missing_task"] == result["missing_owner"] == result["population"]["active"]
    assert "Active groups without owner: 1" in hub.render_risk_report()


def test_empty_workspace(hub: AppService) -> None:
    assert "- Active groups: 0" in hub.render_risk_report()
    output = hub.generate_report("JSON", Path("empty.json"))
    assert not any(json.loads(output.read_text(encoding="utf-8"))["population"].values())


def test_populations_are_disjoint_and_complete_across_formats(hub: AppService) -> None:
    for state in reversed(list(GroupStatus)):
        hub.store.add_group(group(state.value, state))
    now = datetime.now(UTC)
    for days in [-1, 1]:
        name = f"decision-{days}"
        hub.store.add_group(group(name, GroupStatus.ACCEPTED_RISK))
        hub.store.add_exception(
            ExceptionRecord(
                id=name,
                group_id=name,
                decision_type=ExceptionDecisionType.RISK_ACCEPTED,
                status=ExceptionStatus.APPROVED,
                requested_by="team",
                reason="time bound",
                approver="reviewer",
                compensating_control="temporary control",
                expires_at=now + timedelta(days=days),
            )
        )
    data = json.loads(hub.generate_report("json", Path("r.json")).read_text(encoding="utf-8"))
    population = data["population"]
    assert population["active"] == ["in_progress", "new", "open", "reopened", "triage_needed"]
    assert population["closed"] == ["closed"]
    assert population["awaiting_validation"] == ["resolved"]
    assert population["accepted_risk"] == ["decision-1"]
    assert population["inconsistent"] == ["accepted_risk", "decision--1"]
    expected = sorted(g.id for g in hub.store.list_groups())
    assert sorted(fid for items in population.values() for fid in items) == expected
    assert [g["id"] for g in data["groups"]] == expected
    path = hub.generate_report("csv", Path("r.csv"))
    with path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    assert [r["group_id"] for r in rows] == expected
    assert all(r["group_id"] in population[r["population"]] for r in rows)
    md = hub.render_risk_report()
    assert "Active groups: 5" in md
    assert "Critical Now groups: 5" in md
    assert "Active exceptions: 1" in md
    assert "Inconsistent groups: 2" in md
    assert "Café closed" not in md


def test_invalid_format_cannot_create_or_overwrite_a_file(hub: AppService) -> None:
    path = Path("existing.txt")
    path.write_text("unchanged", encoding="utf-8")
    with pytest.raises(ValueError, match="format"):
        hub.generate_report("typo", path)
    assert path.read_text(encoding="utf-8") == "unchanged"
    result = CliRunner().invoke(app, ["report", "risk", "--format", "wrong", "--out", "a/b"])
    assert result.exit_code == 2
    assert not Path("a").exists()


@pytest.mark.parametrize("fmt", ["markdown", "csv", "json"])
def test_output_is_stable_and_handles_uppercase(hub: AppService, fmt: str) -> None:
    hub.store.add_group(group("FG-2", GroupStatus.NEW))
    hub.store.add_group(group("FG-1", GroupStatus.OPEN))
    first = hub.generate_report(fmt, Path("first")).read_bytes()
    second = hub.generate_report(fmt.upper(), Path("second")).read_bytes()
    assert first == second
    assert first.index(b"FG-1") < first.index(b"FG-2")
