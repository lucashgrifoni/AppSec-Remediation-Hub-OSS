from __future__ import annotations

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import NormalizedFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity
from appsec_remediation_hub.infrastructure.config import Settings


def test_manual_merge_override_persists_and_recorrelates(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    service.store.add_normalized(_sca_finding("NF-1", "RAW-1", "openssl", "CVE-2026-0001"))
    service.store.add_normalized(_sca_finding("NF-2", "RAW-2", "zlib", "CVE-2026-0002"))
    groups = service.correlate_findings()

    override = service.merge_groups(groups[0].id, groups[1].id, "same patch window")
    updated = service.correlate_findings()

    assert override.id.startswith("COR-")
    assert len(updated) == 1
    assert updated[0].finding_ids == ["NF-1", "NF-2"]
    assert {finding.group_id for finding in service.store.list_normalized()} == {updated[0].id}
    assert service.store.list_correlation_overrides()[0].id == override.id


def test_manual_split_override_persists_and_recorrelates(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    service.store.add_normalized(_sca_finding("NF-1", "RAW-1", "openssl", "CVE-2026-0001"))
    service.store.add_normalized(_sca_finding("NF-2", "RAW-2", "openssl", "CVE-2026-0001"))
    groups = service.correlate_findings()

    override = service.split_group(groups[0].id, "NF-2", "different exploitability")
    updated = sorted(service.correlate_findings(), key=lambda group: group.id)

    assert override.id.startswith("COR-")
    assert len(updated) == 2
    assert [group.finding_ids for group in updated] == [["NF-1"], ["NF-2"]]
    assert {finding.group_id for finding in service.store.list_normalized()} == {
        group.id for group in updated
    }
    assert service.store.list_correlation_overrides()[0].id == override.id


def _sca_finding(finding_id: str, raw_id: str, package_name: str, cve: str) -> NormalizedFinding:
    return NormalizedFinding(
        id=finding_id,
        raw_finding_id=raw_id,
        category=Category.SCA,
        severity=NormalizedSeverity.HIGH,
        asset_ref="image:api",
        package_ecosystem="apk",
        package_name=package_name,
        cve=cve,
        fingerprint=f"raw-{finding_id}",
        payload={"source": "test"},
    )
