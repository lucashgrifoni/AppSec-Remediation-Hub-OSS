"""Package identity is distinct from tool category and from the work item."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.cli.app import app


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///identity.db")
    return AppService(Settings())


def ingest(
    hub: AppService,
    purl: str | None,
    *,
    source: str = "cyclonedx",
    target: str = "api",
    version: str = "1",
    scope: str | None = None,
) -> None:
    component = {"bom-ref": "c", "name": "alpha", "type": "library", "version": version}
    if purl is not None:
        component["purl"] = purl
    doc: dict[str, object] = {
        "metadata": {"component": {"name": target}},
        "components": [component],
        "vulnerabilities": [{"id": "example-1", "affects": [{"ref": "c"}]}],
    }
    if source == "trivy":
        entry = {
            "VulnerabilityID": "example-1",
            "PkgName": "alpha",
            "InstalledVersion": version,
            "PkgIdentifier": {"PURL": purl} if purl else {},
        }
        doc = {"Results": [{"Target": target, "Vulnerabilities": [entry]}]}
    path = Path("entry.json")
    path.write_text(json.dumps(doc), encoding="utf-8")
    hub.ingest_file(source, "json", path, scope=scope)
    hub.normalize_findings()


def test_case_b_same_package_across_tools(hub: AppService) -> None:
    ingest(hub, "pkg:npm/alpha@1", source="trivy")
    ingest(hub, "pkg:npm/alpha@1")
    (group,) = hub.correlate_findings()
    assert len(group.finding_ids) == 2
    assert {n.package_ecosystem for n in hub.store.list_normalized()} == {"npm"}
    assert group.payload["sources"] == ["cyclonedx", "trivy"]


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("pkg:npm/alpha@1", "pkg:pypi/alpha@1"),
        ("pkg:npm/%40x/alpha@1", "pkg:npm/%40y/alpha@1"),
        ("pkg:generic/alpha@1?os=x", "pkg:generic/alpha@1?os=y"),
        ("pkg:generic/alpha@1#app", "pkg:generic/alpha@1#lib"),
        ("pkg:maven/Team/alpha@1", "pkg:maven/team/alpha@1"),
        ("pkg:npm/alpha@1", None),
    ],
)
def test_case_c_distinct_identities_never_collapse(
    hub: AppService, left: str, right: str | None
) -> None:
    ingest(hub, left)
    ingest(hub, right)
    assert len(hub.correlate_findings()) == 2


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("pkg:pypi/Foo_Bar@1", "pkg:pypi/foo-bar@1"),
        ("pkg:generic/alpha@1?os=x&arch=z", "pkg:generic/alpha@1?arch=z&os=x"),
        ("pkg:npm/alpha", "pkg:npm/alpha@1"),
    ],
)
def test_ecosystem_and_qualifier_equivalence_keeps_original(
    hub: AppService, left: str, right: str
) -> None:
    ingest(hub, left)
    ingest(hub, right)
    (group,) = hub.correlate_findings()
    assert len(group.finding_ids) == 2
    assert {n.purl for n in hub.store.list_normalized()} == {left, right}


def test_product_scope_and_version_remain_distinct(hub: AppService) -> None:
    ingest(hub, "pkg:npm/alpha@1", scope="main")
    ingest(hub, "pkg:npm/alpha@1", scope="dev")
    ingest(hub, "pkg:npm/alpha@1", scope="main", target="worker")
    ingest(hub, "pkg:npm/alpha@2", scope="main", version="2")
    assert len(hub.correlate_findings()) == 4


@pytest.mark.parametrize("purl", [None, "not-a-package", "pkg:npm/alpha@9"])
def test_uncertain_identity_never_crosses_tools(hub: AppService, purl: str | None) -> None:
    ingest(hub, purl)
    ingest(hub, purl, source="trivy")
    assert len(hub.correlate_findings()) == 2
    assert all(n.payload["identity_review"] for n in hub.store.list_normalized())


def test_read_only_identity_preview_preserves_work_and_detects_historical_split(
    hub: AppService,
) -> None:
    ingest(hub, "pkg:npm/alpha@1")
    ingest(hub, "pkg:pypi/alpha@1")
    for finding in hub.store.list_normalized():
        finding.package_ecosystem = "library"
        finding.payload = {"source": "cyclonedx"}
        hub.store.add_normalized(finding)
    (legacy,) = hub.correlate_findings()
    (task,) = hub.create_tasks()
    before = Path("identity.db").read_bytes()
    result = CliRunner().invoke(app, ["groups", "identity-preview"])
    assert result.exit_code == 0
    (row,) = json.loads(result.output)
    assert row["group_id"] == legacy.id
    assert len(row["proposed_keys"]) == 2
    assert row["tasks"] == [task.id]
    assert "split" in row["changes"]
    assert Path("identity.db").read_bytes() == before


def test_manual_overrides_are_flagged_without_reassigning_findings(hub: AppService) -> None:
    ingest(hub, "pkg:npm/alpha@1")
    ingest(hub, "pkg:pypi/alpha@1")
    first, second = hub.correlate_findings()
    override = hub.merge_groups(first.id, second.id, "shared patch")
    (merged,) = hub.correlate_findings()
    (row,) = hub.identity_preview()
    assert row["overrides"] == [override.id]
    assert row["group_id"] == merged.id
    assert hub.store.list_groups() == [merged]


def test_preview_missing_workspace_does_not_create_a_database(hub: AppService) -> None:
    result = CliRunner().invoke(app, ["groups", "identity-preview"])
    assert result.exit_code == 2
    assert not Path("identity.db").exists()


def test_preview_reports_legacy_merge_and_does_not_transfer_decisions(hub: AppService) -> None:
    for source in ("cyclonedx", "trivy"):
        ingest(hub, "pkg:npm/alpha@1", source=source, scope="team/main")
    for item in hub.store.list_normalized():
        item.package_ecosystem = item.payload["source"]
        item.payload = {"source": item.package_ecosystem}
        hub.store.add_normalized(item)
    assert len(hub.correlate_findings()) == 2
    assert len(hub.create_tasks()) == 2
    preview = hub.identity_preview()
    assert len(preview) == 2
    assert all("merge" in row["changes"] for row in preview)
    assert len(hub.store.list_groups()) == 2
    assert len(hub.store.list_tasks()) == 2


def test_preview_flags_orphan_links_and_incomplete_coordinates(hub: AppService) -> None:
    ingest(hub, "pkg:npm/alpha", version="unknown")
    (group,) = hub.correlate_findings()
    group.finding_ids.append("NF-missing")
    hub.store.add_group(group)
    (row,) = hub.identity_preview()
    assert sorted(row["review"]) == sorted(group.finding_ids)
    (item,) = hub.store.list_normalized()
    item.raw_finding_id = "RAW-missing"
    item.payload = {}
    hub.store.add_normalized(item)
    (row,) = hub.identity_preview()
    assert row["proposed_keys"] == []
    assert "review" in row["changes"]
    group.category = Category.SAST
    hub.store.add_group(group)
    assert hub.identity_preview() == []
