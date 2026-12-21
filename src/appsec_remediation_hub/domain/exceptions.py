"""Rules for a decision bound to one active group and a finite interval."""

from __future__ import annotations

from datetime import datetime

from appsec_remediation_hub.domain.entities import ExceptionRecord, FindingGroup
from appsec_remediation_hub.domain.enums import (
    Category,
    ExceptionDecisionType,
    ExceptionStatus,
    GroupStatus,
    PriorityClass,
)
from appsec_remediation_hub.domain.lifecycle import ACTIVE_STATES


def require_target(
    group: FindingGroup | None, record: ExceptionRecord, at: datetime
) -> FindingGroup:
    if (
        not group
        or group.merged_into
        or group.category == Category.VEX
        or group.status not in ACTIVE_STATES
    ):
        raise ValueError("exception requires an existing active group")
    if group.fingerprint != record.subject or group.reopened_count != record.recurrences:
        raise ValueError("exception subject or cycle changed, submit a new request")
    if not group.owner.strip() or not record.requested_by.strip() or not record.reason.strip():
        raise ValueError("owner, requester and reason are required")
    if not record.expires_at or record.expires_at.utcoffset() is None or record.expires_at <= at:
        raise ValueError("expiry must be a future timestamp with a time zone")
    if record.decision_type == ExceptionDecisionType.FIXED:
        raise ValueError("a fix requires validated task evidence")
    return group


def approve(
    record: ExceptionRecord, group: FindingGroup, approver: str, control: str, at: datetime
) -> ExceptionRecord:
    if record.status != ExceptionStatus.REQUESTED:
        raise ValueError("only requested exceptions can be approved")
    if (
        not approver.strip()
        or approver.strip().casefold() == record.requested_by.strip().casefold()
    ):
        raise ValueError("approver must differ from requester")
    if not control.strip() and (
        group.priority_class == PriorityClass.CRITICAL_NOW
        or record.decision_type == ExceptionDecisionType.DEFERRED_WITH_MITIGATION
    ):
        raise ValueError("this exception requires a compensating control")
    return record.model_copy(
        update={
            "status": ExceptionStatus.APPROVED,
            "approver": approver.strip(),
            "compensating_control": control.strip(),
            "updated_at": at,
        }
    )


def accept_risk(group: FindingGroup, record: ExceptionRecord, at: datetime) -> FindingGroup:
    payload = {
        **group.payload,
        "accepted_by_exception": record.id,
        "previous_group_status": group.status.value,
    }
    return group.model_copy(
        update={"status": GroupStatus.ACCEPTED_RISK, "payload": payload, "updated_at": at}
    )


def restore_work(group: FindingGroup, expired: set[str], at: datetime) -> FindingGroup:
    """Only undo the matching hold. Expiration is not a new observation."""
    if group.status != GroupStatus.ACCEPTED_RISK:
        return group
    payload = dict(group.payload)
    decision = payload.get("accepted_by_exception")
    if decision and decision not in expired:
        return group
    payload.pop("accepted_by_exception", None)
    previous = payload.pop("previous_group_status", None)
    state = next((state for state in ACTIVE_STATES if state.value == previous), GroupStatus.OPEN)
    return group.model_copy(update={"status": state, "payload": payload, "updated_at": at})
