"""Policies for explicit regrouping, separate from automatic identity matching."""

from __future__ import annotations

from datetime import datetime

from appsec_remediation_hub.domain.entities import (
    CorrelationOverride,
    Evidence,
    ExceptionRecord,
    FindingGroup,
    RemediationTask,
)
from appsec_remediation_hub.domain.enums import (
    Category,
    ExceptionStatus,
    TaskStatus,
)
from appsec_remediation_hub.domain.lifecycle import ACTIVE_STATES
from appsec_remediation_hub.domain.task_policy import baseline


def check_decision(
    decision: CorrelationOverride,
    groups: dict[str, FindingGroup],
    tasks: list[RemediationTask],
    evidence: list[Evidence],
    exceptions: list[ExceptionRecord],
) -> None:
    if not decision.reason.strip() or not decision.actor.strip():
        raise ValueError("a reason and actor are required")
    targets = {
        key for key in (decision.group_id, decision.left_group_id, decision.right_group_id) if key
    }
    for key in targets:
        if key not in groups:
            raise ValueError(f"unknown group: {key}")
        if (
            groups[key].merged_into
            or groups[key].status not in ACTIVE_STATES
            or groups[key].category == Category.VEX
        ):
            raise ValueError("regrouping requires active remediation groups")
    if decision.group_id:
        members = groups[decision.group_id].finding_ids
        if len(members) < 2:
            raise ValueError("split requires a group with at least two findings")
        if decision.finding_id not in members:
            raise ValueError("finding is not part of this group")
    elif len(targets) != 2:
        raise ValueError("a merge requires two distinct groups")
    elif decision.left_group_id and decision.right_group_id in groups[
        decision.left_group_id
    ].payload.get("merged_group_ids", []):
        raise ValueError("review the prior merge before reusing a historical group ID")
    work = [task for task in tasks if task.group_id in targets]
    task_ids = {task.id for task in work}
    if any(task.status != TaskStatus.OPEN for task in work) or any(
        item.task_id in task_ids or item.group_id in targets for item in evidence
    ):
        raise ValueError("regroup before work starts or evidence is attached")
    if any(
        item.group_id in targets
        and item.status in {ExceptionStatus.REQUESTED, ExceptionStatus.APPROVED}
        for item in exceptions
    ):
        raise ValueError("review outstanding exceptions before regrouping")


def merge_records(
    left: FindingGroup, right: FindingGroup, at: datetime
) -> tuple[FindingGroup, FindingGroup]:
    history = {left.id, right.id}
    for group in (left, right):
        history.update(group.payload.get("merged_group_ids", []))
    survivor = left.model_copy(
        update={
            "finding_ids": sorted(set(left.finding_ids + right.finding_ids)),
            "payload": {**left.payload, "merged_group_ids": sorted(history)},
            "updated_at": at,
        }
    )
    previous = right.model_copy(
        update={
            "payload": {**right.payload, "merged_into": left.id},
            "updated_at": at,
        }
    )
    return survivor, previous


def merge_tasks(
    left: str, right: str, tasks: list[RemediationTask], at: datetime
) -> list[RemediationTask]:
    by_group = {t.group_id: t for t in tasks}
    source = by_group.get(right)
    if not source:
        return []
    target = by_group.get(left)
    if not target:
        return [source.model_copy(update={"group_id": left, "updated_at": at})]
    changes = [source.model_copy(update={"status": TaskStatus.SUPERSEDED, "updated_at": at})]
    if source.due_at and (not target.due_at or source.due_at < target.due_at):
        # Retain the tighter deadline. Never extend the surviving task's clock.
        prior = baseline(target)
        updated = target.model_copy(
            update={"due_at": source.due_at, "sla_basis": "manual-merge", "updated_at": at}
        )
        if target.policy_baseline.get("due_at") == prior["due_at"]:
            updated.policy_baseline = {
                **target.policy_baseline,
                "due_at": baseline(updated)["due_at"],
            }
        changes.append(updated)
    return changes


def fingerprint_aliases(groups: list[FindingGroup]) -> dict[str, str]:
    """Follow stored links to the current target, including multi-step merges."""
    by_id = {group.id: group for group in groups}
    aliases = {}
    for group in groups:
        current = group
        visited: set[str] = set()
        while target := current.merged_into:
            if target not in by_id or target in visited:
                raise ValueError(f"review invalid merge history for {group.id}")
            visited.add(target)
            current = by_id[target]
        if current.id != group.id:
            aliases[group.fingerprint] = current.fingerprint
    return aliases
