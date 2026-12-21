"""Classify a single reporting cut without changing stored remediation state."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from appsec_remediation_hub.domain.declarations import project_declarations
from appsec_remediation_hub.domain.entities import (
    ExceptionRecord,
    FindingGroup,
    NormalizedFinding,
    RemediationTask,
)
from appsec_remediation_hub.domain.enums import (
    Category,
    ExceptionDecisionType,
    ExceptionStatus,
    GroupStatus,
    PriorityClass,
    TaskStatus,
)
from appsec_remediation_hub.domain.lifecycle import ACTIVE_STATES
from appsec_remediation_hub.domain.periods import Coverage


def effective(record: ExceptionRecord, at: datetime) -> bool:
    return bool(
        record.status == ExceptionStatus.APPROVED
        and record.approver
        and record.approver.strip()
        and record.requested_by.strip()
        and record.requested_by.strip().casefold() != record.approver.strip().casefold()
        and record.reason.strip()
        and record.expires_at
        and record.expires_at.utcoffset() is not None
        and record.expires_at > at
    )


def _bucket(group: FindingGroup, accepted: set[str]) -> str:
    if group.status in ACTIVE_STATES:
        return "active"
    if group.status == GroupStatus.CLOSED:
        return "closed"
    if group.status == GroupStatus.RESOLVED:
        return "awaiting_validation"
    if group.status == GroupStatus.ACCEPTED_RISK and group.id in accepted:
        return "accepted_risk"
    return "inconsistent"


@dataclass(frozen=True)
class RiskSnapshot:
    groups: list[FindingGroup]
    tasks: list[RemediationTask]
    exceptions: list[ExceptionRecord]
    population: dict[str, list[str]]
    active_exceptions: list[str]
    missing_owner: list[str]
    missing_task: list[str]
    declarations: list[dict[str, Any]] = field(default_factory=list)
    legacy_declarations: list[str] = field(default_factory=list)
    coverage: Coverage | None = None

    @classmethod
    def capture(
        cls,
        groups: list[FindingGroup],
        tasks: list[RemediationTask],
        exceptions: list[ExceptionRecord],
        at: datetime,
        findings: list[NormalizedFinding] | None = None,
        coverage: Coverage | None = None,
    ) -> RiskSnapshot:
        legacy = {g.id for g in groups if g.category == Category.VEX}
        groups = [g for g in groups if g.id not in legacy]
        tasks = [task for task in tasks if task.group_id not in legacy]
        eligible = {
            group.id: group
            for group in groups
            if group.status in ACTIVE_STATES or group.status == GroupStatus.ACCEPTED_RISK
        }
        approved = [
            item
            for item in exceptions
            if item.group_id in eligible
            and effective(item, at)
            and (not item.subject or item.subject == eligible[item.group_id].fingerprint)
            and (
                item.recurrences is None
                or item.recurrences == eligible[item.group_id].reopened_count
            )
            and (
                eligible[item.group_id].priority_class != PriorityClass.CRITICAL_NOW
                or bool((item.compensating_control or "").strip())
            )
        ]
        accepted = {
            item.group_id
            for item in approved
            if item.decision_type == ExceptionDecisionType.RISK_ACCEPTED
        }
        population: dict[str, list[str]] = {
            "active": [],
            "closed": [],
            "awaiting_validation": [],
            "accepted_risk": [],
            "inconsistent": [],
        }
        for group in sorted(groups, key=lambda item: item.id):
            population[_bucket(group, accepted)].append(group.id)
        active = set(population["active"])
        assigned = {g.id for g in groups if g.owner.strip()}
        with_tasks = {task.group_id for task in tasks if task.status != TaskStatus.CLOSED}
        return cls(
            groups=sorted(groups, key=lambda item: (-item.score, item.id)),
            tasks=sorted(tasks, key=lambda item: item.id),
            exceptions=sorted(exceptions, key=lambda item: item.id),
            population=population,
            active_exceptions=sorted(item.id for item in approved),
            missing_owner=sorted(active - assigned),
            missing_task=sorted(active - with_tasks),
            declarations=project_declarations(findings or []),
            legacy_declarations=sorted(legacy),
            coverage=coverage,
        )
