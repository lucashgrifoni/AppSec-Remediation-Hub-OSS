"""Reopen once per confirmed observation and validate evidence in its own cycle."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import Evidence, RemediationTask
from appsec_remediation_hub.domain.enums import (
    EvidenceConfidence,
    EvidenceVerdict,
    GroupStatus,
    TaskStatus,
)
from appsec_remediation_hub.infrastructure.config import Settings


def deliver(hub: AppService, label: str) -> str:
    run = hub.ingest_file(
        "manual",
        "csv",
        Path("sample.csv"),
        scope="alpha/main",
        producer_run=label,
        observed_at=datetime.now(UTC) - (timedelta(days=1) if label == "first" else timedelta()),
    )
    hub.normalize_findings(run.id)
    return run.id


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    instance = AppService(Settings(database_url="sqlite:///cycles.db"))
    Path("sample.csv").write_text(
        "asset_ref,category,severity,title,cve,repository\n"
        "alpha,sca,high,case A,example-1,local/app\n",
        encoding="utf-8",
    )
    deliver(instance, "first")
    instance.correlate_findings()
    instance.create_tasks()
    return instance


def attach(hub: AppService, task_id: str, content: str = "test result") -> Evidence:
    path = Path(f"{task_id}.txt")
    path.write_text(content, encoding="utf-8")
    return hub.attach_evidence(task_id, "test", path, EvidenceConfidence.HIGH)


def finish(hub: AppService) -> RemediationTask:
    (task,) = hub.store.list_tasks()
    attach(hub, task.id)
    hub.validate_task(task.id)
    return hub.close_task(task.id)


def test_recurrence_creates_one_actionable_successor_and_preserves_prior_cycle(
    hub: AppService,
) -> None:
    old = finish(hub)
    assert not hub.create_tasks()
    run = deliver(hub, "second")
    (group,) = hub.correlate_findings()
    assert group.status == GroupStatus.REOPENED
    assert group.reopened_count == 1
    assert len(hub.store.list_tasks()) == 2
    assert not hub.create_tasks()
    hub.correlate_findings()
    (new,) = [item for item in hub.store.list_tasks() if item.status != TaskStatus.CLOSED]
    assert new.previous_task_id == old.id
    assert new.cycle == 2
    assert new.observation_run_id == run
    assert new.evidence_confidences == []
    assert hub.store.get_task(old.id) == old
    with pytest.raises(ValueError, match="no attached evidence"):
        hub.validate_task(new.id)
    with pytest.raises(ValueError, match="closed"):
        hub.validate_task(old.id)
    with pytest.raises(ValueError, match="closed"):
        attach(hub, old.id)
    attach(hub, new.id, "another test result")
    hub.validate_task(new.id)
    assert hub.close_task(new.id).status == TaskStatus.CLOSED
    assert hub.correlate_findings()[0].status == GroupStatus.CLOSED
    assert hub.store.get_task(old.id) == old


def test_open_cycle_does_not_duplicate_work(hub: AppService) -> None:
    deliver(hub, "second")
    hub.correlate_findings()
    assert not hub.create_tasks()
    assert len(hub.store.list_tasks()) == 1


def test_interrupted_reopening_rolls_back_group_and_task(
    hub: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = finish(hub)
    deliver(hub, "second")
    original = hub.store.add_task

    def interrupted(task: RemediationTask) -> None:
        original(task)
        raise RuntimeError("interrupted")

    with monkeypatch.context() as changes:
        changes.setattr(hub.store, "add_task", interrupted)
        with pytest.raises(RuntimeError, match="interrupted"):
            hub.correlate_findings()
    assert hub.store.get_group(old.group_id).status == GroupStatus.CLOSED
    assert hub.store.list_tasks() == [old]
    hub.correlate_findings()
    assert len(hub.store.list_tasks()) == 2


@pytest.mark.parametrize("stage", ["attach", "validate", "close"])
def test_interrupted_cycle_changes_do_not_leave_partial_work(
    hub: AppService, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    (task,) = hub.store.list_tasks()
    if stage in {"validate", "close"}:
        attach(hub, task.id)
    if stage == "close":
        hub.validate_task(task.id)
    before = (
        hub.store.get_task(task.id),
        hub.store.get_group(task.group_id),
        hub.store.list_evidence(),
    )

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("failed audit")

    monkeypatch.setattr(hub, "_audit", fail)
    action = {
        "attach": lambda: attach(hub, task.id),
        "validate": lambda: hub.validate_task(task.id),
        "close": lambda: hub.close_task(task.id),
    }[stage]
    with pytest.raises(RuntimeError, match="failed audit"):
        action()
    assert (
        hub.store.get_task(task.id),
        hub.store.get_group(task.group_id),
        hub.store.list_evidence(),
    ) == before


@pytest.mark.parametrize("stage", ["validate", "close"])
def test_changed_artifact_invalidates_evidence(hub: AppService, stage: str) -> None:
    (task,) = hub.store.list_tasks()
    evidence = attach(hub, task.id)
    if stage == "close":
        hub.validate_task(task.id)
    Path(evidence.path).write_text("different", encoding="utf-8")
    command = hub.validate_task if stage == "validate" else hub.close_task
    with pytest.raises(ValueError, match="evidence"):
        command(task.id)
    assert hub.store.get_task(task.id).status != TaskStatus.CLOSED


@pytest.mark.parametrize("change", ["group_id", "cycle", "digest", "subject"])
def test_validation_refuses_legacy_and_mismatched_evidence(hub: AppService, change: str) -> None:
    (task,) = hub.store.list_tasks()
    item = attach(hub, task.id)
    assert len(item.digest) == 64
    updates = {"group_id": "other", "cycle": 3, "digest": None, "subject": "another-group"}
    hub.store.add_evidence(item.model_copy(update={change: updates[change]}))
    with pytest.raises(ValueError, match="evidence"):
        hub.validate_task(task.id)


def test_directory_is_not_evidence(hub: AppService) -> None:
    (task,) = hub.store.list_tasks()
    item = hub.attach_evidence(task.id, "test", Path.cwd(), EvidenceConfidence.HIGH)
    assert item.verdict == EvidenceVerdict.INCONCLUSIVE
    assert not hub.store.get_task(task.id).validated_evidence_ids


def test_attaching_after_validation_requires_another_validation(hub: AppService) -> None:
    (task,) = hub.store.list_tasks()
    attach(hub, task.id)
    hub.validate_task(task.id)
    with pytest.raises(ValueError, match="validated"):
        attach(hub, task.id, "other")


def test_replacing_proof_requires_a_recorded_withdrawal(hub: AppService) -> None:
    (task,) = hub.store.list_tasks()
    proof = attach(hub, task.id)
    hub.validate_task(task.id, actor="reviewer")
    with pytest.raises(ValueError, match="reason"):
        hub.withdraw_validation(task.id, "", "reviewer")
    reopened = hub.withdraw_validation(task.id, "outdated file", "reviewer")
    assert reopened.status == TaskStatus.IN_PROGRESS
    assert not reopened.validated_evidence_ids
    with pytest.raises(ValueError, match="evidence"):
        hub.validate_task(task.id)
    replacement = attach(hub, task.id, "fresh proof")
    validated = hub.validate_task(task.id, actor="reviewer")
    assert validated.validated_evidence_ids == [replacement.id]
    assert validated.validated_by == "reviewer"
    assert proof in hub.store.list_evidence()
    hub.close_task(task.id)
    with pytest.raises(ValueError, match="closed"):
        hub.withdraw_validation(task.id, "outdated file", "reviewer")
