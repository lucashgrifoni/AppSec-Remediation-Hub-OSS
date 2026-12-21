"""Delivery, observation and partial persistence invariants for the local workflow."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import FindingGroup, IngestionRun, RawFinding
from appsec_remediation_hub.domain.enums import GroupStatus
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.cli.app import app

HEADER = "asset_ref,category,severity,title,cve,repository\n"
ROW = "alpha,sca,high,case A,example-1,local/app\n"
T0 = datetime(2025, 2, 1, tzinfo=UTC)


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///hub.db")
    Path("one.csv").write_text(HEADER + ROW, encoding="utf-8")
    return AppService(Settings())


def deliver(
    hub: AppService, run_id: str, when: datetime = T0, scope: str = "project/main"
) -> IngestionRun:
    return hub.ingest_file(
        "manual", "csv", Path("one.csv"), producer_run=run_id, scope=scope, observed_at=when
    )


def closed(hub: AppService, identified: bool = True) -> FindingGroup:
    if identified:
        deliver(hub, "1")
    else:
        hub.ingest_file("manual", "csv", Path("one.csv"))
    hub.normalize_findings()
    (group,) = hub.correlate_findings()
    group.status = GroupStatus.CLOSED
    group.updated_at = T0 + timedelta(days=1)
    group.payload["closed_at"] = group.updated_at.isoformat()
    hub.store.add_group(group)
    return group


def test_recalculation_preserves_closed_state_and_history(hub: AppService) -> None:
    previous = closed(hub, identified=False)
    (current,) = hub.correlate_findings()
    assert current.status == GroupStatus.CLOSED
    assert current.reopened_count == 0
    assert current.created_at == previous.created_at
    assert current.updated_at == previous.updated_at
    assert current.payload == previous.payload


def test_repeated_legacy_delivery_cannot_establish_recurrence(hub: AppService) -> None:
    closed(hub, identified=False)
    hub.ingest_file("manual", "csv", Path("one.csv"))
    hub.normalize_findings()
    (group,) = hub.correlate_findings()
    assert group.status == GroupStatus.CLOSED
    assert len(group.finding_ids) == 2
    assert hub.store.list_audit_events()[-1].details["review"] == [group.id]


def test_exact_replay_preserves_one_logical_delivery(hub: AppService) -> None:
    first = deliver(hub, "job-1")
    replay = deliver(hub, "job-1")
    assert replay.id == first.id
    assert len(hub.store.list_ingestion_runs()) == 1
    assert len(hub.store.list_raw()) == 1
    assert hub.store.list_audit_events()[-1].event == "ingestion.replay"


@pytest.mark.parametrize("change", ["content", "timestamp"])
def test_conflict_is_kept_for_review_but_cannot_create_work(hub: AppService, change: str) -> None:
    deliver(hub, "job-1")
    when = T0
    if change == "content":
        Path("one.csv").write_text(HEADER + ROW.replace("high", "low"), encoding="utf-8")
    else:
        when = T0 + timedelta(days=2)
    conflict = deliver(hub, "job-1", when)
    assert conflict.conflict
    assert deliver(hub, "job-1", when).id == conflict.id
    assert len(hub.store.list_raw()) == 2
    result = hub.normalize_findings("all")
    assert len(result.normalized) == 1
    assert len(result.quarantined) == 1


@pytest.mark.parametrize(
    ("when", "scope", "expected"),
    [
        (T0 - timedelta(days=1), "project/main", GroupStatus.CLOSED),
        (T0 + timedelta(days=1), "project/main", GroupStatus.CLOSED),
        (T0 + timedelta(days=2), "project/main", GroupStatus.REOPENED),
        (T0 + timedelta(days=2), "project/dev", GroupStatus.CLOSED),
    ],
)
def test_recurrence_needs_newer_comparable_observation(
    hub: AppService, when: datetime, scope: str, expected: GroupStatus
) -> None:
    old = closed(hub)
    deliver(hub, "2", when, scope)
    hub.normalize_findings()
    group = next(g for g in hub.correlate_findings() if g.id == old.id)
    assert group.status == expected
    again = next(g for g in hub.correlate_findings() if g.id == old.id)
    assert again.reopened_count == int(expected == GroupStatus.REOPENED)


@pytest.mark.parametrize("when", [T0.replace(tzinfo=None), datetime(2999, 1, 1, tzinfo=UTC)])
def test_observation_must_be_aware_and_not_in_the_future(hub: AppService, when: datetime) -> None:
    with pytest.raises(ValueError, match="observed"):
        deliver(hub, "invalid", when)


def test_cli_identified_delivery_and_invalid_time(hub: AppService) -> None:
    args = [
        "ingest",
        "file",
        "--source",
        "manual",
        "--format",
        "csv",
        "--path",
        "one.csv",
        "--scope",
        "project/main",
        "--producer-run",
        "1",
        "--observed-at",
    ]
    runner = CliRunner()
    assert runner.invoke(app, [*args, "invalid"]).exit_code == 2
    assert runner.invoke(app, [*args, T0.isoformat()]).exit_code == 0
    assert hub.store.list_ingestion_runs()[0].observed_at == T0


def test_interrupted_ingestion_has_no_orphan_rows(
    hub: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(run: IngestionRun) -> None:
        raise RuntimeError("interrupted")

    with monkeypatch.context() as changes:
        changes.setattr(hub.store, "add_ingestion_run", interrupt)
        with pytest.raises(RuntimeError, match="interrupted"):
            hub.ingest_file("manual", "csv", Path("one.csv"))
    assert hub.store.list_raw() == []
    assert hub.store.list_ingestion_runs() == []
    assert not hub.store.list_audit_events()
    hub.ingest_file("manual", "csv", Path("one.csv"))
    assert len(hub.store.list_raw()) == 1


def test_interrupted_raw_write_does_not_commit_half_a_batch(
    hub: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_raw = hub.store.add_raw

    def interrupt(raw: RawFinding) -> RawFinding:
        add_raw(raw)
        raise RuntimeError("interrupted")

    monkeypatch.setattr(hub.store, "add_raw", interrupt)
    with pytest.raises(RuntimeError, match="interrupted"):
        hub.ingest_file("manual", "csv", Path("one.csv"))
    assert hub.store.list_raw() == []


def test_concurrent_retries_share_one_committed_import(hub: AppService) -> None:
    hub.init_workspace()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: deliver(hub, "worker"), range(2)))
    assert results[0].id == results[1].id
    assert len(hub.store.list_raw()) == 1


@pytest.mark.parametrize("stage", ["normalize", "correlate"])
def test_interrupted_batch_can_restart_without_partial_state(
    hub: AppService, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    deliver(hub, "1")
    if stage == "correlate":
        hub.normalize_findings()

    def interrupt(*args: object, **kwargs: object) -> None:
        raise RuntimeError("failed audit")

    with monkeypatch.context() as changes:
        changes.setattr(hub, "_audit", interrupt)
        execute = hub.normalize_findings if stage == "normalize" else hub.correlate_findings
        with pytest.raises(RuntimeError, match="failed audit"):
            execute()
    assert not hub.store.list_groups()
    if stage == "normalize":
        assert not hub.store.list_normalized()
        hub.normalize_findings()
    assert hub.store.list_normalized()[0].group_id is None
    assert len(hub.correlate_findings()) == 1


def test_an_older_delivery_cannot_make_a_group_look_new(hub: AppService) -> None:
    group = closed(hub)
    deliver(hub, "2", T0 + timedelta(hours=4))
    hub.normalize_findings()
    assert hub.correlate_findings()[0].status == GroupStatus.CLOSED
    deliver(hub, "3", T0 + timedelta(days=4))
    hub.normalize_findings()
    updated = hub.correlate_findings()[0]
    assert updated.id == group.id
    assert updated.status == GroupStatus.REOPENED
    assert updated.reopened_count == 1


@pytest.mark.parametrize("value", [None, "unknown", "2026-01-01T12:00:00"])
def test_legacy_closed_at_requires_review(hub: AppService, value: str | None) -> None:
    group = closed(hub)
    group.payload["closed_at"] = value
    hub.store.add_group(group)
    deliver(hub, "2", T0 + timedelta(days=2))
    hub.normalize_findings()
    assert hub.correlate_findings()[0].status == GroupStatus.CLOSED


def test_cli_requires_a_nonempty_scope_for_producer_id(hub: AppService) -> None:
    with pytest.raises(ValueError, match="scope"):
        hub.ingest_file("manual", "csv", Path("one.csv"), producer_run="job")
    with pytest.raises(ValueError, match="blank"):
        deliver(hub, "  ")
