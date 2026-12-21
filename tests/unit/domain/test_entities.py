from __future__ import annotations

from datetime import UTC, datetime

import pytest

from appsec_remediation_hub.domain.entities import (
    CorrelationOverride,
    ExceptionRecord,
    RawFinding,
    RemediationTask,
)
from appsec_remediation_hub.domain.enums import (
    Category,
    CorrelationOverrideType,
    EvidenceConfidence,
    ExceptionDecisionType,
    ExceptionStatus,
    PriorityClass,
    TaskStatus,
)
from appsec_remediation_hub.domain.model import DomainValidationError


def test_raw_finding_requires_non_empty_hash() -> None:
    with pytest.raises(DomainValidationError, match="raw_payload_hash must not be empty"):
        RawFinding(
            id="RAW-1",
            source="trivy",
            source_format="json",
            category=Category.SCA,
            raw_payload_hash="",
            raw_payload={},
            ingestion_run_id="RUN-1",
        )


def test_exception_requested_requires_expiration() -> None:
    with pytest.raises(
        DomainValidationError, match="exceptions requested or approved must have expires_at"
    ):
        ExceptionRecord(
            id="EX-1",
            group_id="FG-1",
            decision_type=ExceptionDecisionType.DEFERRED_WITH_MITIGATION,
            status=ExceptionStatus.REQUESTED,
            requested_by="dev",
            reason="needs maintenance window",
        )


def test_exception_approver_must_differ_from_requester() -> None:
    with pytest.raises(
        DomainValidationError, match="exception approver must differ from requester"
    ):
        ExceptionRecord(
            id="EX-1",
            group_id="FG-1",
            decision_type=ExceptionDecisionType.DEFERRED_WITH_MITIGATION,
            status=ExceptionStatus.APPROVED,
            requested_by="dev",
            approver="dev",
            reason="needs maintenance window",
            expires_at=datetime(2026, 6, 30, tzinfo=UTC),
        )


def test_critical_now_task_cannot_close_with_only_low_confidence_evidence() -> None:
    with pytest.raises(
        DomainValidationError,
        match="Critical Now tasks cannot close with only low-confidence evidence",
    ):
        RemediationTask(
            id="TASK-1",
            group_id="FG-1",
            title="Fix",
            owner="appsec",
            status=TaskStatus.CLOSED,
            priority_class=PriorityClass.CRITICAL_NOW,
            evidence_confidences=[EvidenceConfidence.LOW],
        )


def test_correlation_merge_override_requires_both_groups() -> None:
    with pytest.raises(
        DomainValidationError, match="merge override requires left_group_id and right_group_id"
    ):
        CorrelationOverride(
            id="COR-1",
            override_type=CorrelationOverrideType.MERGE,
            reason="same remediation",
            left_group_id="FG-001",
        )


def test_correlation_split_override_requires_group_and_finding() -> None:
    with pytest.raises(
        DomainValidationError, match="split override requires group_id and finding_id"
    ):
        CorrelationOverride(
            id="COR-1",
            override_type=CorrelationOverrideType.SPLIT,
            reason="false positive duplicate",
            group_id="FG-001",
        )
