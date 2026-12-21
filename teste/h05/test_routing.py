"""Changing a team is independent of remediation state."""

from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import FindingGroup
from appsec_remediation_hub.domain.enums import Category, GroupStatus
from appsec_remediation_hub.infrastructure.config import Settings


@pytest.mark.parametrize("owner", ["green", "", None])
def test_routing_preserves_the_lifecycle_and_records_real_changes(
    tmp_path: Path, owner: str | None
) -> None:
    hub = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'db'}"))
    for state in GroupStatus:
        hub.store.add_group(
            FindingGroup(
                id=state.value,
                title="Example",
                status=state,
                category=Category.SCA,
                asset_ref="alpha",
                owner="blue",
                fingerprint=state.value,
            )
        )
    policy = tmp_path / "ownership.yml"
    value = "null" if owner is None else f"'{owner}'"
    policy.write_text(f"assets:\n  alpha:\n    owner: {value}\n", encoding="utf-8")
    groups = hub.route_ownership(policy)
    for group in groups:
        previous = GroupStatus(group.id)
        expected = previous
        if previous in {GroupStatus.NEW, GroupStatus.TRIAGE_NEEDED, GroupStatus.OPEN}:
            expected = GroupStatus.OPEN if owner else GroupStatus.TRIAGE_NEEDED
        assert group.status == expected
        assert group.owner == (owner or "")
        assert group.reopened_count == 0
        assert group.payload.get("assignment_needed", False) == (not owner)
    events = [event for event in hub.store.list_audit_events() if event.event == "ownership.change"]
    assert len(events) == len(GroupStatus)
    assert all(event.details["previous_owner"] == "blue" for event in events)
    assert hub.route_ownership(policy) == groups
    assert len([e for e in hub.store.list_audit_events() if e.event == "ownership.change"]) == len(
        events
    )


def test_fallback_replaces_stale_assignment(tmp_path: Path) -> None:
    hub = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'db'}"))
    hub.store.add_group(
        FindingGroup(
            id="FG-001",
            title="Example",
            category=Category.SCA,
            asset_ref="alpha",
            fingerprint="abc",
        )
    )
    policy = tmp_path / "ownership.yml"
    policy.write_text("assets:\n  alpha:\n    owner: blue\n", encoding="utf-8")
    assert hub.route_ownership(policy)[0].owner == "blue"
    policy.write_text("fallback_owner: green\n", encoding="utf-8")
    assert hub.route_ownership(policy)[0].owner == "green"
