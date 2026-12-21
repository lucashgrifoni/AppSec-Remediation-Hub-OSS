"""Evidence-gated closure is the control this project markets itself on.

Before these tests existed, `arh tasks close` closed any task below `critical-now` with
zero evidence at exit 0 and silently flipped its FindingGroup to `closed`, and the
`critical-now` guard was satisfied by `--confidence high --path <nonexistent>`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.enums import (
    EvidenceConfidence,
    EvidenceVerdict,
    GroupStatus,
    PriorityClass,
    TaskStatus,
)
from appsec_remediation_hub.infrastructure.config import Settings

REPO_ROOT = Path(__file__).parents[2]


def _seeded_service(tmp_path: Path) -> AppService:
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    service.ingest_file("trivy", "json", REPO_ROOT / "samples" / "trivy.json")
    service.normalize_findings("latest")
    service.correlate_findings()
    service.route_ownership(REPO_ROOT / "samples" / "ownership.example.yml")
    service.score_groups()
    service.create_tasks()
    return service


def _task_below_critical(service: AppService) -> str:
    for task in service.store.list_tasks():
        if task.priority_class != PriorityClass.CRITICAL_NOW:
            return task.id
    raise AssertionError("fixture expected at least one non-critical task")


def test_close_refuses_a_task_with_no_evidence(tmp_path: Path) -> None:
    service = _seeded_service(tmp_path)
    task_id = _task_below_critical(service)
    group_id = service.store.get_task(task_id).group_id  # type: ignore[union-attr]

    with pytest.raises(ValueError, match="requires validated evidence"):
        service.close_task(task_id)

    assert service.store.get_task(task_id).status == TaskStatus.OPEN  # type: ignore[union-attr]
    assert service.store.get_group(group_id).status != GroupStatus.CLOSED  # type: ignore[union-attr]


def test_close_refuses_a_task_that_was_never_validated(tmp_path: Path) -> None:
    service = _seeded_service(tmp_path)
    task_id = _task_below_critical(service)
    artifact = tmp_path / "clean.sarif"
    artifact.write_text("{}", encoding="utf-8")

    service.attach_evidence(task_id, "scan", artifact, EvidenceConfidence.HIGH)

    with pytest.raises(ValueError, match="requires validated evidence"):
        service.close_task(task_id)


def test_evidence_pointing_at_a_missing_artifact_cannot_close_a_critical_task(
    tmp_path: Path,
) -> None:
    """The bypass: a `--confidence high` label over a file that does not exist."""
    service = _seeded_service(tmp_path)
    critical = next(
        task
        for task in service.store.list_tasks()
        if task.priority_class == PriorityClass.CRITICAL_NOW
    )

    evidence = service.attach_evidence(
        critical.id, "scan", tmp_path / "does-not-exist.sarif", EvidenceConfidence.HIGH
    )

    # The stored record must not claim more than the verdict supports.
    assert evidence.verdict == EvidenceVerdict.INCONCLUSIVE
    assert evidence.confidence == EvidenceConfidence.LOW
    assert EvidenceConfidence.HIGH not in service.store.get_task(critical.id).evidence_confidences  # type: ignore[union-attr]

    with pytest.raises(ValueError, match="no attached evidence"):
        service.validate_task(critical.id)
    with pytest.raises(ValueError, match="requires validated evidence"):
        service.close_task(critical.id)


def test_validated_task_closes_and_carries_its_group_through_resolved(tmp_path: Path) -> None:
    service = _seeded_service(tmp_path)
    task_id = _task_below_critical(service)
    group_id = service.store.get_task(task_id).group_id  # type: ignore[union-attr]
    artifact = tmp_path / "clean.sarif"
    artifact.write_text("{}", encoding="utf-8")

    service.attach_evidence(task_id, "scan", artifact, EvidenceConfidence.HIGH)
    # Attaching evidence is what makes `in_progress` reachable.
    assert service.store.get_task(task_id).status == TaskStatus.IN_PROGRESS  # type: ignore[union-attr]

    assert service.validate_task(task_id).status == TaskStatus.VALIDATED
    assert service.close_task(task_id).status == TaskStatus.CLOSED
    assert service.store.get_group(group_id).status == GroupStatus.CLOSED  # type: ignore[union-attr]


def test_closing_an_already_closed_task_is_refused(tmp_path: Path) -> None:
    service = _seeded_service(tmp_path)
    task_id = _task_below_critical(service)
    artifact = tmp_path / "clean.sarif"
    artifact.write_text("{}", encoding="utf-8")
    service.attach_evidence(task_id, "scan", artifact, EvidenceConfidence.HIGH)
    service.validate_task(task_id)
    service.close_task(task_id)

    with pytest.raises(ValueError, match="already closed"):
        service.close_task(task_id)
