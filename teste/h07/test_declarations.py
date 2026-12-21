"""Supplier declarations are review material, never new remediation work."""

import json
from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    return AppService(Settings(database_url="sqlite:///review.db"))


def store(hub: AppService, **data: object) -> None:
    path = Path("vex.json")
    path.write_text(json.dumps(data), encoding="utf-8")
    run = hub.ingest_file("vex", "json", path)
    hub.normalize_findings(run.id)
    hub.normalize_findings(run.id)


def test_products_and_unknowns_are_preserved_without_work(hub: AppService) -> None:
    statement = {
        "vulnerability": {"name": "example-1"},
        "products": [
            {"@id": "product-a", "version": "1"},
            {"name": "product-b"},
            {},
        ],
        "status": "not_affected",
        "justification": "test case",
    }
    store(hub, statements=[statement], author="local author", timestamp="2026-01-01T00:00:00Z")
    assert not hub.correlate_findings()
    assert not hub.score_groups()
    assert not hub.create_tasks()
    assert not hub.github_issue_payloads()
    declarations = hub.declarations()
    assert len(declarations) == 3
    by_product = {row["product"]: row for row in declarations}
    assert by_product["product-a"]["version"] == "1"
    assert by_product["product-b"]["issuer"] == "local author"
    assert by_product["product-b"]["timestamp"] == "2026-01-01T00:00:00Z"
    assert by_product["product-b"]["justification"] == "test case"
    assert "product" in by_product[None]["missing"]
    assert all(row["review"] == "pending" for row in declarations)
    assert hub.store.list_raw()[0].raw_payload == statement
    report = hub.generate_report("json", Path("report.json"))
    assert json.loads(report.read_text(encoding="utf-8"))["declarations"] == declarations


def test_context_and_conflicts_do_not_override_existing_work(hub: AppService) -> None:
    Path("sample.csv").write_text(
        "asset_ref,category,severity,title,cve,repository\n"
        "alpha,sca,high,case A,example-1,local/app\n",
        encoding="utf-8",
    )
    run = hub.ingest_file("manual", "csv", Path("sample.csv"))
    hub.normalize_findings(run.id)
    (group,) = hub.correlate_findings()
    (task,) = hub.create_tasks()
    store(
        hub,
        statements=[{"product": "alpha", "vulnerability": "example-1", "status": "not_affected"}],
    )
    store(
        hub,
        vulnerabilities=[
            {"id": "example-1", "affects": [{"ref": "alpha"}], "analysis": {"state": "exploitable"}}
        ],
    )
    assert hub.correlate_findings() == [group]
    assert not hub.create_tasks()
    assert hub.store.list_tasks() == [task]
    assert not hub.store.list_exceptions()
    assert [row["review"] for row in hub.declarations()] == ["conflict", "conflict"]
    assert all(row["candidate_groups"] == [group.id] for row in hub.declarations())


def test_partial_and_distinct_versions_stay_separate(hub: AppService) -> None:
    store(
        hub,
        statements=[
            {},
            {"products": [], "vulnerability": "sample"},
            *[
                {
                    "vulnerability": "example-2",
                    "products": [{"name": "lib", "version": version}],
                    "status": status,
                }
                for version, status in (("1", "affected"), ("2", "fixed"))
            ],
        ],
    )
    assert not hub.correlate_findings()
    records = hub.declarations()
    assert len(records) == 4
    assert all(row["review"] == "pending" for row in records)
    assert len([row for row in records if "product" in row["missing"]]) == 2
