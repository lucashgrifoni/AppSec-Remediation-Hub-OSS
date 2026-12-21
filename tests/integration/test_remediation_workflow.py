from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.enums import EvidenceConfidence, ExceptionDecisionType
from appsec_remediation_hub.infrastructure.config import Settings


def test_exception_and_evidence_workflow(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    repo_root = Path(__file__).parents[2]
    service.init_workspace()
    service.ingest_file("trivy", "json", repo_root / "samples" / "trivy.json")
    service.normalize_findings("latest")
    service.correlate_findings()
    service.route_ownership(repo_root / "samples" / "ownership.example.yml")
    service.score_groups()
    tasks = service.create_tasks()
    evidence_path = tmp_path / "clean.sarif"
    evidence_path.write_text("{}", encoding="utf-8")

    evidence = service.attach_evidence(tasks[0].id, "scan", evidence_path, EvidenceConfidence.HIGH)
    validated = service.validate_task(tasks[0].id)
    closed = service.close_task(tasks[0].id)
    exception = service.request_exception(
        tasks[1].group_id,
        ExceptionDecisionType.DEFERRED_WITH_MITIGATION,
        datetime.now(UTC) + timedelta(days=1),
        "maintenance window",
        "developer",
    )

    assert evidence.id.startswith("EV-")
    assert validated.status.value == "validated"
    assert closed.status.value == "closed"
    assert exception.id.startswith("EX-")


def test_critical_exception_requires_different_approver(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    sample = Path(__file__).parents[2] / "samples" / "trivy.json"
    service.ingest_file("trivy", "json", sample)
    service.normalize_findings()
    service.correlate_findings()
    service.score_groups()
    record = service.request_exception(
        "FG-001",
        ExceptionDecisionType.DEFERRED_WITH_MITIGATION,
        datetime.now(UTC) + timedelta(days=1),
        "maintenance window",
        "developer",
    )

    with pytest.raises(ValueError, match="approver"):
        service.approve_exception(record.id, "developer", "temporary mitigation")
