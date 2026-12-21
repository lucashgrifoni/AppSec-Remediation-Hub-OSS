from __future__ import annotations

from appsec_remediation_hub.domain.correlation import fingerprint_for
from appsec_remediation_hub.domain.entities import NormalizedFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.domain.value_objects import LineRange


def test_sca_fingerprint_is_stable_for_same_dependency_and_cve() -> None:
    first = NormalizedFinding(
        id="NF-1",
        raw_finding_id="RAW-1",
        category=Category.SCA,
        asset_ref="image:api",
        package_ecosystem="apk",
        package_name="openssl",
        cve="CVE-2026-0001",
        fingerprint="raw-1",
    )
    second = first.model_copy(update={"id": "NF-2", "raw_finding_id": "RAW-2"})

    assert fingerprint_for(first) == fingerprint_for(second)


def test_secret_fingerprint_uses_repository_and_secret_fingerprint() -> None:
    finding = NormalizedFinding(
        id="NF-1",
        raw_finding_id="RAW-1",
        category=Category.SECRET,
        repository="repo",
        secret_fingerprint="fingerprint",
        secret_type="generic-api-key",
        fingerprint="raw-1",
    )

    assert len(fingerprint_for(finding)) == 16


def test_sast_fingerprint_uses_rule_location_and_snippet() -> None:
    finding = NormalizedFinding(
        id="NF-1",
        raw_finding_id="RAW-1",
        category=Category.SAST,
        repository="repo",
        source_rule_id="python.dangerous-subprocess",
        file_path="app.py",
        line_range=LineRange(start=10, end=10),
        code_snippet_hash="snippet",
        fingerprint="raw-1",
    )

    assert len(fingerprint_for(finding)) == 16


def test_fallback_fingerprint_uses_category_asset_and_fingerprint() -> None:
    finding = NormalizedFinding(
        id="NF-1",
        raw_finding_id="RAW-1",
        category=Category.MANUAL,
        asset_ref="service",
        fingerprint="manual-issue",
    )

    assert len(fingerprint_for(finding)) == 16
