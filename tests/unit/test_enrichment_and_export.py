from __future__ import annotations

from datetime import date

import httpx

from appsec_remediation_hub.domain.entities import FindingGroup, NormalizedFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity, PriorityClass
from appsec_remediation_hub.infrastructure.enrichment.epss import fetch_epss
from appsec_remediation_hub.infrastructure.enrichment.kev import fetch_kev
from appsec_remediation_hub.infrastructure.exporters.ocsf import export_findings


class _Response:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, object]:
        return {"data": [{"cve": "CVE-1", "epss": "0.9", "percentile": "0.99"}]}


class _KevResponse:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, object]:
        return {"vulnerabilities": [{"cveID": "CVE-1"}, {"cveID": "CVE-2"}]}


def _raise_connect_error(*args, **kwargs):  # type: ignore[no-untyped-def]
    raise httpx.ConnectError("offline")


def test_fetch_epss_maps_api_response(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("httpx.get", lambda *args, **kwargs: _Response())

    record = fetch_epss(["CVE-1"])["CVE-1"]

    assert record.score == 0.9
    assert record.percentile == 0.99
    assert record.as_of is None
    assert record.model_version is None


class _EpssWithMetadata:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, object]:
        return {
            "model_version": "v2026.06.17",
            "data": [{"cve": "CVE-1", "epss": "0.5", "percentile": "0.8", "date": "2026-06-17"}],
        }


def test_fetch_epss_captures_as_of_and_model_version(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("httpx.get", lambda *args, **kwargs: _EpssWithMetadata())

    record = fetch_epss(["CVE-1"])["CVE-1"]

    assert record.score == 0.5
    assert record.as_of == date(2026, 6, 17)
    assert record.model_version == "v2026.06.17"


def test_fetch_epss_is_offline_safe(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("httpx.get", _raise_connect_error)

    assert fetch_epss(["CVE-1"]) == {}
    assert fetch_epss([]) == {}


def test_fetch_kev_maps_api_response(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("httpx.get", lambda *args, **kwargs: _KevResponse())

    result = fetch_kev()

    assert set(result) == {"CVE-1", "CVE-2"}
    assert result["CVE-1"].ransomware is False
    assert result["CVE-1"].due_date is None


class _KevWithDetail:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, object]:
        return {
            "vulnerabilities": [
                {"cveID": "CVE-9", "knownRansomwareCampaignUse": "Known", "dueDate": "2026-07-01"}
            ]
        }


def test_fetch_kev_captures_ransomware_and_due_date(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("httpx.get", lambda *args, **kwargs: _KevWithDetail())

    record = fetch_kev()["CVE-9"]

    assert record.ransomware is True
    assert record.due_date == date(2026, 7, 1)


def test_fetch_kev_is_offline_safe(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("httpx.get", _raise_connect_error)

    assert fetch_kev() == {}


def test_ocsf_export_contains_vulnerability_finding_shape() -> None:
    group = FindingGroup(
        id="FG-1",
        title="CVE in package",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.HIGH,
        priority_class=PriorityClass.HIGH,
        score=75,
    )
    finding = NormalizedFinding(
        id="NF-1",
        raw_finding_id="RAW-1",
        category=Category.SCA,
        severity=NormalizedSeverity.HIGH,
        asset_ref="asset",
        package_name="openssl",
        cve="CVE-1",
        fingerprint="abc",
        group_id="FG-1",
    )

    payload = export_findings([group], [finding])

    assert payload[0]["class_uid"] == 2002
    assert payload[0]["risk_score"] == 75
