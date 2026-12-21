"""Manual regrouping must preserve identity, work history and observations."""

from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import NormalizedFinding
from appsec_remediation_hub.domain.enums import (
    Category,
    EvidenceConfidence,
    GroupStatus,
    NormalizedSeverity,
    TaskStatus,
)
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.cli.app import app


def observe(hub: AppService, name: str, package: str) -> None:
    hub.store.add_normalized(
        NormalizedFinding(
            id=name,
            raw_finding_id=f"raw-{name}",
            category=Category.SCA,
            severity=NormalizedSeverity.HIGH,
            asset_ref="local",
            package_ecosystem="apk",
            package_name=package,
            cve="example",
            fingerprint=f"fp-{name}",
            payload={"source": name},
        )
    )


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///manual.db")
    service = AppService(Settings())
    for name in "abc":
        observe(service, name, name)
    service.correlate_findings()
    return service


def memberships(hub: AppService) -> dict[str, list[str]]:
    current = {g.id: g.finding_ids for g in hub.correlate_findings()}
    assert {g.id: g.finding_ids for g in hub.store.list_groups()} == current
    assert {n.id: n.group_id for n in hub.store.list_normalized()} == {
        n: group for group, members in current.items() for n in members
    }
    return current


def test_replay_does_not_lose_the_merge_or_recycle_group_ids(hub: AppService) -> None:
    a, b, c = hub.store.list_groups()
    hub.merge_groups(a.id, b.id, "one remediation")
    expected = {a.id: ["a", "b"], c.id: ["c"]}
    assert memberships(hub) == expected
    assert memberships(hub) == expected
    observe(hub, "d", "b")
    observe(hub, "e", "e")
    assert memberships(hub) == {a.id: ["a", "b", "d"], c.id: ["c"], "FG-004": ["e"]}
    assert hub.store.get_group(a.id).payload["sources"] == ["a", "b", "d"]


def test_split_original_representative_keeps_remaining_group(hub: AppService) -> None:
    a, b, c = hub.store.list_groups()
    hub.merge_groups(a.id, b.id, "one remediation")
    hub.correlate_findings()
    hub.split_group(a.id, "a", "separate patch")
    expected = {a.id: ["b"], c.id: ["c"], "FG-004": ["a"]}
    assert memberships(hub) == expected
    assert memberships(hub) == expected


def test_old_task_and_group_remain_addressable_without_a_false_closure(hub: AppService) -> None:
    a, b, _ = hub.store.list_groups()
    a.payload["routing_note"] = "reviewed"
    hub.store.add_group(a)
    first, second, _ = hub.create_tasks()
    hub.merge_groups(a.id, b.id, "one remediation")
    hub.correlate_findings()
    assert hub.store.get_group(b.id) is not None
    assert hub.store.get_group(b.id).payload["merged_into"] == a.id
    assert hub.store.get_group(b.id).status == b.status
    assert set(hub._risk_snapshot().population["active"]) == {a.id, "FG-003"}
    assert not hub._risk_snapshot().population["closed"]
    assert hub.store.get_group(a.id).payload["routing_note"] == "reviewed"
    assert hub.store.get_task(second.id).status.value == "superseded"
    assert hub.store.get_task(first.id).status == TaskStatus.OPEN
    assert hub.create_tasks() == []
    assert all(t.status != TaskStatus.CLOSED for t in hub.store.list_tasks())
    with pytest.raises(ValueError, match=r"active group|superseded"):
        hub.validate_task(second.id)


@pytest.mark.parametrize("action", ["merge", "split"])
def test_decision_and_audit_commit_together(
    hub: AppService, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    observe(hub, "a2", "a")
    a, b, _ = hub.correlate_findings()

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(hub, "_audit", fail)
    record = hub.merge_groups if action == "merge" else hub.split_group
    with pytest.raises(RuntimeError, match="audit unavailable"):
        record(a.id, b.id if action == "merge" else "a2", "reviewed")
    assert hub.store.list_correlation_overrides() == []


@pytest.mark.parametrize(("right", "reason"), [("FG-001", "same"), ("FG-002", "  ")])
def test_invalid_merge_is_a_cli_error_without_a_saved_decision(
    hub: AppService, right: str, reason: str
) -> None:
    result = CliRunner().invoke(app, ["groups", "merge", "FG-001", right, "--reason", reason])
    assert result.exit_code == 2
    assert hub.store.list_correlation_overrides() == []


def test_a_later_closure_cannot_be_lost_to_a_pending_merge(hub: AppService) -> None:
    a, b, _ = hub.store.list_groups()
    hub.merge_groups(a.id, b.id, "one remediation")
    b.status = GroupStatus.CLOSED
    hub.store.add_group(b)
    hub.correlate_findings()
    assert hub.store.get_group(b.id) == b
    assert hub.store.get_group(a.id) == a
    assert any(event.event == "correlation.review" for event in hub.store.list_audit_events())
    hub.correlate_findings()
    assert sum(e.event == "correlation.review" for e in hub.store.list_audit_events()) == 1


def test_chained_merge_and_replay_are_stable(hub: AppService) -> None:
    a, b, c = hub.store.list_groups()
    hub.merge_groups(b.id, c.id, "second window")
    hub.merge_groups(a.id, b.id, "first window")
    for _ in range(2):
        assert memberships(hub) == {a.id: ["a", "b", "c"]}
    assert hub.store.get_group(a.id).payload["merged_group_ids"] == [a.id, b.id, c.id]


def test_merging_cannot_move_existing_evidence(hub: AppService) -> None:
    a, b, _ = hub.store.list_groups()
    first, *_ = hub.create_tasks()
    evidence = Path("proof.txt")
    evidence.write_text("local review", encoding="utf-8")
    hub.attach_evidence(first.id, "review", evidence, EvidenceConfidence.HIGH)
    with pytest.raises(ValueError, match=r"evidence|work"):
        hub.merge_groups(a.id, b.id, "one window")
    assert not hub.store.list_correlation_overrides()


def test_tighter_deadline_is_preserved_on_the_surviving_task(hub: AppService) -> None:
    a, b, _ = hub.store.list_groups()
    first, second, _ = hub.create_tasks()
    second.due_at = first.due_at - timedelta(days=2)
    hub.store.add_task(second)
    hub.merge_groups(a.id, b.id, "one window")
    hub.correlate_findings()
    assert hub.store.get_task(first.id).due_at == second.due_at
    assert hub.store.get_task(first.id).created_at == first.created_at


def test_older_split_with_recorded_membership_survives_upgrade(hub: AppService) -> None:
    observe(hub, "a2", "a")
    a, *_ = hub.correlate_findings()
    override = hub.split_group(a.id, "a2", "separate patch")
    prior = memberships(hub)
    hub.store.add_correlation_override(override)
    assert memberships(hub) == prior


def test_previously_merged_members_remain_linked_when_old_group_is_missing(hub: AppService) -> None:
    a, b, c = hub.store.list_groups()
    hub.merge_groups(a.id, b.id, "one patch")
    a.finding_ids.append("b")
    a.payload["merged_group_ids"] = [a.id, b.id]
    hub.store.add_group(a)
    hub.store.delete_group(b.id)
    for item in hub.store.list_normalized():
        if item.id == "b":
            hub.store.add_normalized(item.model_copy(update={"group_id": a.id}))
    assert memberships(hub) == {a.id: ["a", "b"], c.id: ["c"]}
    assert hub.store.list_correlation_overrides()[0].review_reason
    observe(hub, "d", "d")
    assert memberships(hub) == {a.id: ["a", "b"], c.id: ["c"], "FG-004": ["d"]}


def test_a_recycled_historical_id_cannot_absorb_an_unrelated_group(hub: AppService) -> None:
    a, b, c = hub.store.list_groups()
    hub.merge_groups(a.id, b.id, "historical merge")
    a.payload["merged_group_ids"] = [a.id, b.id]
    hub.store.add_group(a)
    assert memberships(hub) == {a.id: ["a"], b.id: ["b"], c.id: ["c"]}
    assert hub.store.list_correlation_overrides()[0].review_reason


def test_a_single_open_task_moves_without_losing_its_clock(hub: AppService) -> None:
    a, b, _ = hub.store.list_groups()
    (task,) = hub._create_tasks({b.id})
    hub.merge_groups(a.id, b.id, "one window")
    hub.correlate_findings()
    assert hub.store.get_task(task.id) == task.model_copy(
        update={
            "group_id": a.id,
            "updated_at": hub.store.get_task(task.id).updated_at,
        }
    )
