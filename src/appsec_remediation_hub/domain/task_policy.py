"""Synchronize a live task without replacing manual changes or extending a deadline."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from appsec_remediation_hub.domain.entities import FindingGroup, RemediationTask


def baseline(task: RemediationTask) -> dict[str, str | None]:
    return {
        "owner": task.owner,
        "priority_class": task.priority_class.value,
        "due_at": task.due_at.isoformat() if task.due_at else None,
    }


def synchronize(
    task: RemediationTask, group: FindingGroup, deadline: datetime, basis: str, at: datetime
) -> RemediationTask:
    current = baseline(task)
    expected = task.policy_baseline
    proposed = {
        "owner": group.owner,
        "priority_class": group.priority_class.value,
        "due_at": deadline.isoformat(),
    }
    # With no recorded baseline, a discrepancy may have been intentional.
    manual = {key for key in current if current[key] != expected.get(key, proposed[key])}
    updates: dict[str, Any] = {}
    if "owner" not in manual:
        updates["owner"] = group.owner
    if "priority_class" not in manual:
        updates["priority_class"] = group.priority_class
    if (
        "due_at" not in manual
        and "priority_class" not in manual
        and (task.due_at is None or deadline <= task.due_at)
    ):
        updates.update(due_at=deadline, sla_basis=basis)
    result = task.model_copy(update=updates)
    applied = baseline(result)
    for key in manual:
        applied[key] = expected.get(key, proposed[key])
    result = result.model_copy(update={"policy_baseline": applied, "review_fields": sorted(manual)})
    return task if task == result else result.model_copy(update={"updated_at": at})
