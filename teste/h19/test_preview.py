"""Simulate remote observations. No API calls or automatic reconciliation."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import FindingGroup
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.cli.app import app


def test_remote_snapshot_is_only_a_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    hub = AppService(Settings(database_url="sqlite:///local.db"))
    hub.init_workspace()
    hub.store.add_group(
        FindingGroup(id="G", title="example", category=Category.MANUAL, fingerprint="a")
    )
    hub.create_tasks()
    (first,) = hub.preview_issues("org/project", {})
    assert first["action"] == "create"
    key = first["key"]
    seen = {"baseline": first["digest"], "current": first["digest"], "number": 5}

    def action(state: dict) -> str:
        (entry,) = hub.preview_issues("org/project", {key: state})
        return entry["action"]

    assert action(seen) == "unchanged"
    assignment = Path("assignment.yml")
    assignment.write_text("fallback_owner: other", encoding="utf-8")
    hub.route_ownership(assignment)
    assert action(seen) == "update"
    assert action({**seen, "current": "manual edit"}) == "conflict"
    assert action({"uncertain": True}) == "reconcile"
    assert action({**seen, "closed": True}) == "conflict"
    assert hub.preview_issues("org/other", {})[0]["key"] != key
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///local.db")
    state = Path("remote.json")
    state.write_text(json.dumps({key: seen}), encoding="utf-8")
    output = CliRunner().invoke(
        app, ["sync", "preview", "--repo", "org/project", "--state", str(state)]
    )
    assert output.exit_code == 0, output.output
    assert json.loads(output.stdout)[0]["action"] == "update"
