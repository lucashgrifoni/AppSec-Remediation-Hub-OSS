"""Lifecycle transition policies for remediation objects."""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from typing import Any, overload

from appsec_remediation_hub.domain.entities import (
    ExceptionRecord,
    FindingGroup,
    RemediationTask,
    utc_now,
)
from appsec_remediation_hub.domain.enums import ExceptionStatus, GroupStatus, TaskStatus

ACTIVE_STATES = frozenset(
    {
        GroupStatus.NEW,
        GroupStatus.TRIAGE_NEEDED,
        GroupStatus.OPEN,
        GroupStatus.IN_PROGRESS,
        GroupStatus.REOPENED,
    }
)


class IllegalTransitionError(ValueError):
    """Raised when a lifecycle transition is not allowed."""


def assign_owner(group: FindingGroup, owner: str) -> FindingGroup:
    """Only initial triage may depend on assignment. Preserve later decisions."""
    status = group.status
    if status in {GroupStatus.NEW, GroupStatus.OPEN, GroupStatus.TRIAGE_NEEDED}:
        status = GroupStatus.OPEN if owner else GroupStatus.TRIAGE_NEEDED
    payload = dict(group.payload)
    if owner:
        payload.pop("assignment_needed", None)
    else:
        payload["assignment_needed"] = True
    if (group.owner, group.status, group.payload) == (owner, status, payload):
        return group
    return group.model_copy(
        update={"owner": owner, "status": status, "payload": payload, "updated_at": utc_now()}
    )


GROUP_TRANSITIONS: dict[GroupStatus, set[GroupStatus]] = {
    GroupStatus.NEW: {GroupStatus.TRIAGE_NEEDED, GroupStatus.OPEN},
    GroupStatus.TRIAGE_NEEDED: {GroupStatus.OPEN, GroupStatus.ACCEPTED_RISK},
    GroupStatus.OPEN: {GroupStatus.IN_PROGRESS, GroupStatus.RESOLVED, GroupStatus.ACCEPTED_RISK},
    GroupStatus.IN_PROGRESS: {GroupStatus.RESOLVED, GroupStatus.REOPENED},
    GroupStatus.RESOLVED: {GroupStatus.CLOSED, GroupStatus.REOPENED},
    GroupStatus.CLOSED: {GroupStatus.REOPENED},
    GroupStatus.REOPENED: {GroupStatus.OPEN, GroupStatus.IN_PROGRESS},
    GroupStatus.ACCEPTED_RISK: {GroupStatus.CLOSED, GroupStatus.REOPENED},
}

# ``VALIDATED`` is deliberately the only door into ``CLOSED``: evidence-gated closure is
# the control this project exists to enforce, so the transition table — not just the
# service — refuses to close work that was never validated.
TASK_TRANSITIONS: dict[TaskStatus, set[TaskStatus]] = {
    TaskStatus.SUPERSEDED: set(),
    TaskStatus.OPEN: {TaskStatus.IN_PROGRESS, TaskStatus.BLOCKED},
    TaskStatus.IN_PROGRESS: {TaskStatus.BLOCKED, TaskStatus.VALIDATED},
    TaskStatus.BLOCKED: {TaskStatus.IN_PROGRESS},
    TaskStatus.VALIDATED: {TaskStatus.CLOSED, TaskStatus.IN_PROGRESS},
    TaskStatus.CLOSED: {TaskStatus.REOPENED},
    TaskStatus.REOPENED: {TaskStatus.IN_PROGRESS, TaskStatus.BLOCKED},
}

EXCEPTION_TRANSITIONS: dict[ExceptionStatus, set[ExceptionStatus]] = {
    ExceptionStatus.REQUESTED: {ExceptionStatus.APPROVED, ExceptionStatus.REJECTED},
    ExceptionStatus.APPROVED: {ExceptionStatus.EXPIRED, ExceptionStatus.REVOKED},
    ExceptionStatus.REJECTED: {ExceptionStatus.REQUESTED},
    ExceptionStatus.EXPIRED: {ExceptionStatus.REQUESTED},
    ExceptionStatus.REVOKED: {ExceptionStatus.REQUESTED},
}


def shortest_path(
    transitions: Mapping[Any, set[Any]], current: Any, target: Any
) -> list[Any] | None:
    """Return the shortest declared sequence of states from ``current`` to ``target``.

    Returns ``[]`` when the entity is already in the target state and ``None`` when no
    declared route exists. Neighbours are visited in value order so the chosen route is
    deterministic — two runs over the same tables always pick the same intermediate
    states, which the audit trail depends on.
    """
    if current == target:
        return []
    queue: deque[tuple[Any, list[Any]]] = deque([(current, [])])
    seen = {current}
    while queue:
        node, path = queue.popleft()
        for candidate in sorted(transitions.get(node, set()), key=lambda state: state.value):
            if candidate in seen:
                continue
            route = [*path, candidate]
            if candidate == target:
                return route
            seen.add(candidate)
            queue.append((candidate, route))
    return None


class Lifecycle:
    @overload
    def transition(
        self, entity: FindingGroup, to_state: GroupStatus, reason: str, actor: str
    ) -> FindingGroup: ...

    @overload
    def transition(
        self, entity: RemediationTask, to_state: TaskStatus, reason: str, actor: str
    ) -> RemediationTask: ...

    @overload
    def transition(
        self, entity: ExceptionRecord, to_state: ExceptionStatus, reason: str, actor: str
    ) -> ExceptionRecord: ...

    def transition(
        self,
        entity: FindingGroup | RemediationTask | ExceptionRecord,
        to_state: GroupStatus | TaskStatus | ExceptionStatus,
        reason: str,
        actor: str,
    ) -> FindingGroup | RemediationTask | ExceptionRecord:
        if isinstance(entity, FindingGroup):
            self._assert_allowed(entity.status, to_state, GROUP_TRANSITIONS)
            reopened_count = (
                entity.reopened_count + 1
                if to_state == GroupStatus.REOPENED
                else entity.reopened_count
            )
            return entity.model_copy(
                update={
                    "status": to_state,
                    "reopened_count": reopened_count,
                    "updated_at": utc_now(),
                }
            )
        if isinstance(entity, RemediationTask):
            self._assert_allowed(entity.status, to_state, TASK_TRANSITIONS)
            return entity.model_copy(update={"status": to_state, "updated_at": utc_now()})
        self._assert_allowed(entity.status, to_state, EXCEPTION_TRANSITIONS)
        return entity.model_copy(update={"status": to_state, "updated_at": utc_now()})

    @overload
    def advance_to(
        self, entity: FindingGroup, to_state: GroupStatus, reason: str, actor: str
    ) -> FindingGroup: ...

    @overload
    def advance_to(
        self, entity: RemediationTask, to_state: TaskStatus, reason: str, actor: str
    ) -> RemediationTask: ...

    @overload
    def advance_to(
        self, entity: ExceptionRecord, to_state: ExceptionStatus, reason: str, actor: str
    ) -> ExceptionRecord: ...

    def advance_to(
        self,
        entity: FindingGroup | RemediationTask | ExceptionRecord,
        to_state: GroupStatus | TaskStatus | ExceptionStatus,
        reason: str,
        actor: str,
    ) -> FindingGroup | RemediationTask | ExceptionRecord:
        """Walk the shortest declared route to ``to_state``, applying each hop in order.

        Single-hop callers should use :meth:`transition`. This exists for the cases where
        the declared tables require passing through an intermediate state (a group
        reaching ``closed`` must first become ``resolved``) so callers never have to
        hard-code a route that the tables already describe.
        """
        route = shortest_path(self._transitions_for(entity), entity.status, to_state)
        if route is None:
            raise IllegalTransitionError(
                f"no declared route from {entity.status.value} to {to_state.value}"
            )
        current: Any = entity
        for state in route:
            current = self.transition(current, state, reason, actor)
        return current  # type: ignore[no-any-return]

    @staticmethod
    def _transitions_for(
        entity: FindingGroup | RemediationTask | ExceptionRecord,
    ) -> Mapping[Any, set[Any]]:
        if isinstance(entity, FindingGroup):
            return GROUP_TRANSITIONS
        if isinstance(entity, RemediationTask):
            return TASK_TRANSITIONS
        return EXCEPTION_TRANSITIONS

    @staticmethod
    def _assert_allowed(
        current: Any,
        target: Any,
        transitions: Mapping[Any, set[Any]],
    ) -> None:
        if target not in transitions.get(current, set()):
            raise IllegalTransitionError(
                f"illegal transition from {current.value} to {target.value}"
            )
