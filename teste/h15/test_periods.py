"""Only comparable observations can support a period comparison."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.enums import EvidenceConfidence
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.cli.app import app


def compare(before: Path, after: Path) -> dict:
    result = CliRunner().invoke(
        app,
        [
            "report",
            "compare",
            "--before",
            str(before),
            "--after",
            str(after),
            "--out",
            "movement.json",
        ],
    )
    assert result.exit_code == 0, result.output
    return json.loads(Path("movement.json").read_text(encoding="utf-8"))


def test_comparison_with_recurrence_and_scope_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    hub = AppService(Settings(database_url="sqlite:///work.db"))
    path = Path("sample.csv")
    path.write_text(
        "asset_ref,category,severity,title,cve,repository\napp,sca,high,case,example-1,app\n",
        encoding="utf-8",
    )

    def ingest(scope: str, label: str) -> None:
        run = hub.ingest_file(
            "manual", "csv", path, scope=scope, producer_run=label, observed_at=datetime.now(UTC)
        )
        hub.normalize_findings(run.id)
        hub.correlate_findings()
        hub.create_tasks()

    ingest("app/main", "r1")
    before = hub.generate_report("json", Path("before.json"))
    (task,) = hub.store.list_tasks()
    owner = Path("owner.yml")
    owner.write_text("fallback_owner: other", encoding="utf-8")
    hub.route_ownership(owner)
    proof = Path("review.txt")
    proof.write_text("complete", encoding="utf-8")
    hub.attach_evidence(task.id, "test", proof, EvidenceConfidence.HIGH)
    hub.validate_task(task.id)
    hub.close_task(task.id)
    after = hub.generate_report("json", Path("after.json"))
    diff = compare(before, after)
    assert diff["comparable"]
    assert diff["stock"] == [1, 0]
    assert diff["validated_closures"] == [task.group_id]
    assert diff["transfers"] == [task.group_id]
    ingest("app/main", "r2")
    again = hub.generate_report("json", Path("again.json"))
    assert compare(after, again)["recurrences"] == [task.group_id]
    ingest("new/main", "r3")
    changed = hub.generate_report("json", Path("changed.json"))
    blocked = compare(again, changed)
    assert not blocked["comparable"]
    assert blocked["scope_added"]
    assert blocked["risk_reduction"] is None
    assert not compare(after, before)["comparable"]
    invalid = json.loads(before.read_text(encoding="utf-8"))
    invalid["population"]["active"] = []
    malformed = Path("broken.json")
    malformed.write_text(json.dumps(invalid), encoding="utf-8")
    with pytest.raises(ValueError, match="valid Hub"):
        hub.compare_reports(malformed, after, Path("invalid.json"))
    with pytest.raises(ValueError, match="separate"):
        hub.compare_reports(before, after, before)
