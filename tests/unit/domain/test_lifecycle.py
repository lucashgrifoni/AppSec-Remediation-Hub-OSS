from __future__ import annotations

import pytest

from appsec_remediation_hub.domain.entities import ExceptionRecord, FindingGroup, RemediationTask
from appsec_remediation_hub.domain.enums import (
    Category,
    ExceptionDecisionType,
    ExceptionStatus,
    GroupStatus,
    NormalizedSeverity,
    TaskStatus,
)
from appsec_remediation_hub.domain.lifecycle import (
    EXCEPTION_TRANSITIONS,
    GROUP_TRANSITIONS,
    TASK_TRANSITIONS,
    IllegalTransitionError,
    Lifecycle,
    shortest_path,
)


def _group(status: GroupStatus) -> FindingGroup:
    return FindingGroup(
        id="FG-1",
        title="test",
        category=Category.SCA,
        status=status,
        fingerprint="abc",
        severity=NormalizedSeverity.HIGH,
    )


def _task(status: TaskStatus) -> RemediationTask:
    return RemediationTask(
        id="TASK-1",
        group_id="FG-1",
        title="fix",
        owner="appsec",
        status=status,
    )


def _exception(status: ExceptionStatus) -> ExceptionRecord:
    from datetime import UTC, datetime

    return ExceptionRecord(
        id="EX-1",
        group_id="FG-1",
        decision_type=ExceptionDecisionType.DEFERRED_WITH_MITIGATION,
        status=status,
        requested_by="developer",
        reason="maintenance window",
        expires_at=datetime(2027, 6, 30, tzinfo=UTC),
    )


@pytest.mark.parametrize(
    ("current", "target"),
    [(current, target) for current, targets in GROUP_TRANSITIONS.items() for target in targets],
)
def test_lifecycle_allows_declared_group_transitions(
    current: GroupStatus, target: GroupStatus
) -> None:
    updated = Lifecycle().transition(_group(current), target, "valid", "tester")

    assert updated.status == target


@pytest.mark.parametrize(
    ("current", "target"),
    [(current, target) for current, targets in TASK_TRANSITIONS.items() for target in targets],
)
def test_lifecycle_allows_declared_task_transitions(
    current: TaskStatus, target: TaskStatus
) -> None:
    updated = Lifecycle().transition(_task(current), target, "valid", "tester")

    assert updated.status == target


@pytest.mark.parametrize(
    ("current", "target"),
    [(current, target) for current, targets in EXCEPTION_TRANSITIONS.items() for target in targets],
)
def test_lifecycle_allows_declared_exception_transitions(
    current: ExceptionStatus, target: ExceptionStatus
) -> None:
    updated = Lifecycle().transition(_exception(current), target, "valid", "tester")

    assert updated.status == target


def test_lifecycle_increments_reopened_group_count() -> None:
    updated = Lifecycle().transition(
        _group(GroupStatus.CLOSED), GroupStatus.REOPENED, "again", "ci"
    )

    assert updated.reopened_count == 1


@pytest.mark.parametrize(
    ("entity", "target"),
    [
        (_group(GroupStatus.NEW), GroupStatus.CLOSED),
        (_task(TaskStatus.CLOSED), TaskStatus.OPEN),
        (_exception(ExceptionStatus.APPROVED), ExceptionStatus.REQUESTED),
    ],
)
def test_lifecycle_rejects_undeclared_transitions(
    entity: FindingGroup | RemediationTask | ExceptionRecord,
    target: GroupStatus | TaskStatus | ExceptionStatus,
) -> None:
    with pytest.raises(IllegalTransitionError):
        Lifecycle().transition(entity, target, "skip", "tester")


@pytest.mark.parametrize("start", [TaskStatus.OPEN, TaskStatus.IN_PROGRESS])
def test_validated_is_the_only_door_into_closed(start: TaskStatus) -> None:
    """Evidence-gated closure is encoded in the table, not only in the service."""
    with pytest.raises(IllegalTransitionError):
        Lifecycle().transition(_task(start), TaskStatus.CLOSED, "shortcut", "tester")


def test_group_cannot_jump_from_open_to_closed() -> None:
    with pytest.raises(IllegalTransitionError):
        Lifecycle().transition(_group(GroupStatus.OPEN), GroupStatus.CLOSED, "shortcut", "tester")


def test_advance_to_walks_the_declared_route() -> None:
    advanced = Lifecycle().advance_to(
        _group(GroupStatus.OPEN), GroupStatus.RESOLVED, "remediated", "tester"
    )

    assert advanced.status == GroupStatus.RESOLVED


def test_advance_to_reaches_validated_from_open_via_in_progress() -> None:
    advanced = Lifecycle().advance_to(
        _task(TaskStatus.OPEN), TaskStatus.VALIDATED, "validated", "tester"
    )

    assert advanced.status == TaskStatus.VALIDATED


def test_advance_to_is_a_no_op_when_already_in_the_target_state() -> None:
    advanced = Lifecycle().advance_to(
        _task(TaskStatus.VALIDATED), TaskStatus.VALIDATED, "noop", "tester"
    )

    assert advanced.status == TaskStatus.VALIDATED


def test_advance_to_rejects_an_unreachable_state() -> None:
    # No declared transition targets `open`, so a closed task can never walk back to it.
    with pytest.raises(IllegalTransitionError, match="no declared route"):
        Lifecycle().advance_to(_task(TaskStatus.CLOSED), TaskStatus.OPEN, "backwards", "tester")


def test_shortest_path_is_deterministic_and_minimal() -> None:
    route = shortest_path(GROUP_TRANSITIONS, GroupStatus.OPEN, GroupStatus.CLOSED)

    # Repeated calls must agree; the audit trail depends on a stable intermediate state.
    assert route == shortest_path(GROUP_TRANSITIONS, GroupStatus.OPEN, GroupStatus.CLOSED)
    assert route is not None
    assert route[-1] == GroupStatus.CLOSED
    assert len(route) == 2


def test_shortest_path_returns_none_when_unreachable() -> None:
    assert shortest_path(TASK_TRANSITIONS, TaskStatus.CLOSED, TaskStatus.OPEN) is None
