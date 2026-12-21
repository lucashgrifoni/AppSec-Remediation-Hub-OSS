"""The live task follows policy without an implicit extension or lost override."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from appsec_remediation_hub.application import service
from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.enums import (
    EvidenceConfidence,
    ExceptionDecisionType,
    GroupStatus,
    PriorityClass,
)
from appsec_remediation_hub.infrastructure.config import Settings


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    instance = AppService(Settings(database_url="sqlite:///work.db"))
    src = Path("sample.csv")
    src.write_text(
        "asset_ref,category,severity,title,cve,repository\n"
        "alpha,sca,high,case A,example-1,local/app\n",
        encoding="utf-8",
    )
    run = instance.ingest_file("manual", "csv", src)
    instance.normalize_findings(run.id)
    instance.correlate_findings()
    instance.create_tasks()
    return instance


def route(hub: AppService, name: str) -> None:
    file = Path("policy.yml")
    file.write_text(f"fallback_owner: {name}\n", encoding="utf-8")
    hub.route_ownership(file)


def test_live_task_follows_owner_and_score_without_resetting_clock(hub: AppService) -> None:
    (initial,) = hub.store.list_tasks()
    route(hub, "payments")
    (group,) = hub.score_groups()
    (updated,) = hub.store.list_tasks()
    assert updated.owner == "payments"
    assert updated.priority_class == group.priority_class == PriorityClass.MEDIUM
    assert updated.due_at == initial.created_at + timedelta(days=60)
    assert updated.due_at < initial.due_at
    route(hub, "payments")
    hub.score_groups()
    assert hub.store.list_tasks() == [updated]
    hub.store.add_group(group.model_copy(update={"severity": service.NormalizedSeverity.INFO}))
    hub.score_groups()
    (lowered,) = hub.store.list_tasks()
    assert lowered.priority_class == PriorityClass.LOW
    assert lowered.due_at == updated.due_at


def test_manual_change_is_retained_for_review(hub: AppService) -> None:
    (task,) = hub.store.list_tasks()
    due = task.due_at + timedelta(days=1)
    hub.store.add_task(task.model_copy(update={"owner": "manual", "due_at": due}))
    route(hub, "changed")
    hub.score_groups()
    (current,) = hub.store.list_tasks()
    assert current.owner == "manual"
    assert current.due_at == due
    assert set(current.review_fields) == {"owner", "due_at"}


def test_reassignment_expiration_and_declaration_in_one_workflow(
    hub: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    (task,) = hub.store.list_tasks()
    end = datetime.now(UTC) + timedelta(days=1)
    request = hub.request_exception(
        task.group_id, ExceptionDecisionType.RISK_ACCEPTED, end, "planned window", "owner"
    )
    hub.approve_exception(request.id, "reviewer", "control")
    route(hub, "new-team")
    doc = Path("pending.json")
    doc.write_text('{"statements":[{"products":[{},{"name":"alpha"}]}]}', encoding="utf-8")
    run = hub.ingest_file("vex", "json", doc)
    hub.normalize_findings(run.id)
    hub.correlate_findings()
    assert not hub.github_issue_payloads()
    with monkeypatch.context() as changed:
        changed.setattr(service, "utc_now", lambda: end)
        hub.reconcile_exceptions()
        assert not hub.reconcile_exceptions()
    (live,) = hub.store.list_tasks()
    assert (live.id, live.owner, live.cycle) == (task.id, "new-team", 1)
    proof = Path("proof.txt")
    proof.write_text("signed off locally", encoding="utf-8")
    item = hub.attach_evidence(task.id, "test", proof, EvidenceConfidence.MEDIUM)
    hub.validate_task(task.id)
    closed = hub.close_task(task.id)
    route(hub, "other")
    hub.score_groups()
    (group,) = hub.correlate_findings()
    assert (group.status, group.reopened_count) == (GroupStatus.CLOSED, 0)
    assert hub.store.list_tasks() == [closed]
    assert closed.validated_evidence_ids == [item.id]
    report = json.loads(
        hub.generate_report("json", Path("report.json")).read_text(encoding="utf-8")
    )
    assert report["population"]["active"] == []
    assert len(report["declarations"]) == 2
    assert not hub.github_issue_payloads()
