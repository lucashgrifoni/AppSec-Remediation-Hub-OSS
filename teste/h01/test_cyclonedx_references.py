"""H-01. Exercise real ingestion, storage, normalization and CLI using synthetic reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.ids import short_hash, stable_hash
from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.infrastructure.normalizers import normalize
from appsec_remediation_hub.interfaces.cli.app import app

ALPHA = {"bom-ref": "a", "name": "alpha", "type": "library", "version": "1"}
BETA = {"bom-ref": "b", "name": "beta", "type": "library", "version": "2"}
A = {"ref": "a"}
B = {"ref": "b"}


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///test.db")
    return AppService(Settings())


def report(affects: list[Any] | None, **fields: Any) -> Path:
    item: dict[str, Any] = {"id": "example-1"}
    if affects is not None:
        item["affects"] = affects
    doc = {"components": [ALPHA, BETA], "vulnerabilities": [item], **fields}
    path = Path("bom.json")
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_all_references_reach_their_own_component(hub: AppService) -> None:
    run = hub.ingest_file("cyclonedx", "json", report([A, B]))
    assert run.raw_count == 1
    assert run.parse_error_count == 0
    result = hub.normalize_findings(run.id)
    assert {n.package_name for n in result.normalized} == {"alpha", "beta"}
    (raw,) = hub.store.list_raw()
    assert raw.raw_payload["vulnerability"]["affects"] == [A, B]
    assert raw.raw_payload_hash == stable_hash(raw.raw_payload)
    assert {n.raw_finding_id for n in result.normalized} == {raw.id}
    assert len({n.id for n in result.normalized}) == 2
    assert len(hub.store.list_normalized()) == 2
    assert result.references.processed == 2
    assert result.quarantined == []


def test_replay_preserves_groups_and_reordered_delivery_creates_no_extra_work(
    hub: AppService,
) -> None:
    hub.ingest_file("cyclonedx", "json", report([A, B]))
    hub.normalize_findings()
    hub.correlate_findings()
    assert len(hub.create_tasks()) == 2
    original = {n.id: n.group_id for n in hub.store.list_normalized()}
    again = hub.normalize_findings()
    assert again.normalized == []
    assert again.references.processed == 2
    assert {n.id: n.group_id for n in hub.store.list_normalized()} == original
    hub.ingest_file("cyclonedx", "json", report([B, A]))
    hub.normalize_findings("all")
    assert len(hub.store.list_normalized()) == 4
    assert len(hub.correlate_findings()) == 2
    assert hub.create_tasks() == []


def test_resuming_after_first_write_keeps_the_other_reference(hub: AppService) -> None:
    hub.ingest_file("cyclonedx", "json", report([A, B]))
    (raw,) = hub.store.list_raw()
    payload = {
        "vulnerability": {"id": "example-1", "affects": [A]},
        "component": ALPHA,
        "target": "sbom",
    }
    first = normalize(raw.model_copy(update={"raw_payload": payload}))
    hub.store.add_normalized(first)
    assert [n.package_name for n in hub.normalize_findings().normalized] == ["beta"]
    assert len(hub.store.list_normalized()) == 2


def test_single_component_keeps_legacy_identity(hub: AppService) -> None:
    hub.ingest_file("cyclonedx", "json", report([A]))
    (raw,) = hub.store.list_raw()
    (finding,) = hub.normalize_findings().normalized
    assert finding.id == f"NF-{short_hash(raw.id)}"
    assert raw.raw_payload["component"] == ALPHA
    assert finding.package_name == "alpha"
    assert finding.package_version == "1"
    assert finding.fingerprint == short_hash(["sbom", "library", "alpha", "example-1"])


def test_versions_are_preserved_and_only_exact_repeats_collapse(hub: AppService) -> None:
    v1 = {"ref": "a", "versions": [{"version": "1", "status": "affected"}]}
    v2 = {"ref": "a", "versions": [{"range": "vers:generic/>1", "status": "unknown"}]}
    hub.ingest_file("cyclonedx", "json", report([v1, v1, v2]))
    result = hub.normalize_findings()
    assert [n.payload["affects"] for n in result.normalized] == [v1, v2]
    assert [n.payload["affects_index"] for n in result.normalized] == [0, 2]
    assert result.references.processed == 2
    assert result.references.duplicates == 1
    assert result.references.pending == 0
    (raw,) = hub.store.list_raw()
    assert raw.raw_payload["vulnerability"]["affects"] == [v1, v1, v2]


@pytest.mark.parametrize(
    ("ref", "extra", "reason"),
    [
        ({"ref": "absent"}, {}, "unresolved"),
        ({"ref": "alpha"}, {}, "unresolved"),
        ({"ref": "svc"}, {"services": [{"bom-ref": "svc"}]}, "service"),
        (B, {"components": [ALPHA, BETA, BETA]}, "ambiguous"),
        (B, {"services": [{"bom-ref": "b"}]}, "ambiguous"),
        (B, {"components": [ALPHA, {"bom-ref": "b"}]}, "name"),
        ({}, {}, "ref"),
        ({"ref": []}, {}, "ref"),
        ({"ref": " "}, {}, "ref"),
    ],
)
def test_unresolved_sibling_is_visible_without_losing_valid_reference(
    hub: AppService, ref: dict[str, Any], extra: dict[str, Any], reason: str
) -> None:
    run = hub.ingest_file("cyclonedx", "json", report([ref, A], **extra))
    assert run.parse_error_count == 1
    result = hub.normalize_findings()
    assert [n.package_name for n in result.normalized] == ["alpha"]
    assert result.references.pending == 1
    assert result.references.processed == 1
    (raw,) = hub.store.list_raw()
    assert result.quarantined == [raw.id]
    assert "affects[0]" in raw.parse_errors[0]
    assert reason in raw.parse_errors[0]
    again = hub.normalize_findings()
    assert not again.normalized
    assert again.references.pending == 1
    assert hub.store.list_raw()[0].parse_errors == raw.parse_errors
    event = hub.store.list_audit_events()[-1]
    assert event.outcome == "partial"
    assert event.details["references"]["pending"] == 1


@pytest.mark.parametrize("affects", [[], None, [{"ref": "absent"}]])
def test_no_usable_component_never_creates_an_unknown_package(
    hub: AppService, affects: list[Any] | None
) -> None:
    run = hub.ingest_file("cyclonedx", "json", report(affects))
    assert run.parse_error_count == 1
    with pytest.raises(ValueError, match="no findings could be normalized"):
        hub.normalize_findings()
    assert not hub.store.list_normalized()
    assert hub.store.list_raw()[0].parse_errors
    counts = hub.store.list_audit_events()[-1].details["references"]
    assert counts["missing_affects"] == int(not affects)
    assert counts["pending"] == int(bool(affects))


def test_cli_reconciles_mixed_input(hub: AppService) -> None:
    runner = CliRunner()
    path = report([A, A, B, {"ref": "absent"}])
    ingestion = runner.invoke(
        app, ["ingest", "file", "--source", "cyclonedx", "--format", "json", "--path", str(path)]
    )
    assert ingestion.exit_code == 0
    assert "Ingested 1" in ingestion.output
    result = runner.invoke(app, ["normalize"])
    assert result.exit_code == 0
    assert "Normalized 2" in result.output
    assert "processed=2" in result.output
    assert "duplicates=1" in result.output
    assert "pending=1" in result.output
    assert "missing_affects=0" in result.output
    assert "Warning" in result.output


def test_legacy_multi_reference_raw_cannot_guess_a_lost_component(hub: AppService) -> None:
    hub.ingest_file("cyclonedx", "json", report([A, B]))
    (raw,) = hub.store.list_raw()
    legacy = {
        "vulnerability": {"id": "example-1", "affects": [A, B]},
        "component": ALPHA,
        "target": "sbom",
    }
    raw.raw_payload = legacy
    raw.raw_payload_hash = stable_hash(legacy)
    hub.store.add_raw(raw)
    result = hub.normalize_findings()
    assert [item.package_name for item in result.normalized] == ["alpha"]
    assert result.references.pending == 1
    assert "legacy import" in hub.store.list_raw()[0].parse_errors[0]
    assert hub.normalize_findings().normalized == []
    assert len(hub.store.list_raw()[0].parse_errors) == 1


def test_nested_components_and_root_are_resolved_in_their_own_document(hub: AppService) -> None:
    root = {"bom-ref": "root", "name": "app", "components": [ALPHA]}
    path = report([A, B, {"ref": "root"}], metadata={"component": root}, components=[BETA])
    hub.ingest_file("cyclonedx", "json", path)
    result = hub.normalize_findings()
    assert {n.package_name for n in result.normalized} == {"alpha", "beta", "app"}
    assert {n.asset_ref for n in result.normalized} == {"app"}


def test_empty_list_has_its_own_counter_in_a_partial_run(hub: AppService) -> None:
    items = [{"id": "empty", "affects": []}, {"id": "valid", "affects": [B]}]
    hub.ingest_file("cyclonedx", "json", report(None, vulnerabilities=items))
    result = hub.normalize_findings()
    assert result.references.missing_affects == 1
    assert result.references.processed == 1
    assert result.references.pending == 0
    assert [n.package_name for n in result.normalized] == ["beta"]


def test_bad_rating_is_recorded_once_per_relation(hub: AppService) -> None:
    items = [{"id": "bad", "affects": [A, B], "ratings": [{"score": "invalid"}]}]
    hub.ingest_file("cyclonedx", "json", report(None, vulnerabilities=items))
    for _ in range(2):
        with pytest.raises(ValueError, match="no findings could be normalized"):
            hub.normalize_findings()
    assert len(hub.store.list_raw()[0].parse_errors) == 2
    assert hub.store.list_audit_events()[-1].details["references"]["pending"] == 2


def test_unresolved_only_cli_fails_with_counts(hub: AppService) -> None:
    hub.ingest_file("cyclonedx", "json", report([{"ref": "missing"}]))
    result = CliRunner().invoke(app, ["normalize"])
    assert result.exit_code == 2
    assert "pending=1" in result.output
    assert not hub.store.list_normalized()
