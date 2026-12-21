"""One unreadable record must not silently drop every finding behind it.

Before this, a single malformed record aborted `normalize` and permanently wedged the
workspace, while `correlate`, `score` and `report risk` still exited 0 and emitted a
confident "Critical Now groups: 0" — a pipeline that looked like it legitimately found
no risk.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings

HEADER = "asset_ref,category,severity,title,cve,repository\n"
GOOD_ROW_1 = "svc-a,sca,high,First real finding,CVE-2024-0001,org/repo-a\n"
POISON_ROW = "svc-b,not-a-real-category,high,Poison record,CVE-2024-0002,org/repo-b\n"
GOOD_ROW_2 = "svc-c,sast,medium,Second real finding,,org/repo-c\n"


def _service(tmp_path: Path) -> AppService:
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    return service


@pytest.mark.parametrize(
    ("name", "content"),
    [
        # Poison last: everything before it used to survive, so the output looked normal.
        ("poison_last", HEADER + GOOD_ROW_1 + GOOD_ROW_2 + POISON_ROW),
        # Poison first: everything after it used to be dropped entirely.
        ("poison_first", HEADER + POISON_ROW + GOOD_ROW_1 + GOOD_ROW_2),
        ("poison_middle", HEADER + GOOD_ROW_1 + POISON_ROW + GOOD_ROW_2),
    ],
)
def test_a_poison_record_is_quarantined_and_the_rest_survive(
    tmp_path: Path, name: str, content: str
) -> None:
    service = _service(tmp_path)
    report = tmp_path / f"{name}.csv"
    report.write_text(content, encoding="utf-8")
    service.ingest_file("manual", "csv", report)

    result = service.normalize_findings("latest")

    assert len(result.normalized) == 2
    assert len(result.quarantined) == 1
    assert {finding.asset_ref for finding in result.normalized} == {"svc-a", "svc-c"}


def test_the_quarantine_reason_is_recorded_on_the_raw_finding(tmp_path: Path) -> None:
    service = _service(tmp_path)
    report = tmp_path / "poison.csv"
    report.write_text(HEADER + GOOD_ROW_1 + POISON_ROW, encoding="utf-8")
    service.ingest_file("manual", "csv", report)

    result = service.normalize_findings("latest")
    quarantined_id = result.quarantined[0]
    raw = next(item for item in service.store.list_raw() if item.id == quarantined_id)

    assert raw.parse_errors, "the failure reason must stay inspectable on the raw finding"
    assert "normalize failed" in raw.parse_errors[0]


def test_the_run_is_audited_as_partial_not_success(tmp_path: Path) -> None:
    service = _service(tmp_path)
    report = tmp_path / "poison.csv"
    report.write_text(HEADER + GOOD_ROW_1 + POISON_ROW, encoding="utf-8")
    service.ingest_file("manual", "csv", report)

    service.normalize_findings("latest")

    normalize_events = [
        event for event in service.store.list_audit_events() if event.event == "findings.normalize"
    ]
    assert normalize_events, "a normalize run must always leave an audit trail"
    assert normalize_events[-1].outcome == "partial"
    assert normalize_events[-1].details["quarantined"] == 1


def test_a_wholly_unreadable_report_fails_loudly(tmp_path: Path) -> None:
    """Quarantining must not turn a total failure into a silent empty success."""
    service = _service(tmp_path)
    report = tmp_path / "all-poison.csv"
    report.write_text(HEADER + POISON_ROW, encoding="utf-8")
    service.ingest_file("manual", "csv", report)

    with pytest.raises(ValueError, match="no findings could be normalized"):
        service.normalize_findings("latest")


def test_normalize_is_not_permanently_wedged_by_a_poison_record(tmp_path: Path) -> None:
    """Re-running must not re-fail; the good records stay normalized."""
    service = _service(tmp_path)
    report = tmp_path / "poison.csv"
    report.write_text(HEADER + GOOD_ROW_1 + POISON_ROW + GOOD_ROW_2, encoding="utf-8")
    service.ingest_file("manual", "csv", report)

    service.normalize_findings("latest")
    rerun = service.normalize_findings("latest")

    # Already-normalized records are skipped; the poison one is re-quarantined, not fatal.
    assert rerun.normalized == []
    assert len(rerun.quarantined) == 1
    assert len(service.store.list_normalized()) == 2
