"""A unique result may move without duplicating work. Ambiguous results never coalesce."""

import json
from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    return AppService(Settings(database_url="sqlite:///locations.db"))


def send(
    hub: AppService,
    lines: list[int],
    scope: str | None = "app/main",
    driver: str = "local",
    rule: str = "example",
    file: str = "main.py",
    key: str | None = "marker",
) -> None:
    src = Path("input.sarif")
    results = [
        {
            "ruleId": rule,
            "message": {"text": "sample"},
            "suppressions": [{"kind": "external"}],
            "partialFingerprints": {"primaryLocationLineHash": key},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file},
                        "region": {"startLine": line, "endLine": line + 1},
                    }
                }
            ],
        }
        for line in lines
    ]
    doc = {
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": {"name": driver, "rules": [{"id": rule}]}}, "results": results}
        ],
    }
    src.write_text(json.dumps(doc), encoding="utf-8")
    run = hub.ingest_file("semgrep", "sarif", src, scope=scope)
    hub.normalize_findings(run.id)
    hub.correlate_findings()


def test_scoped_move_preserves_original_and_current(hub: AppService) -> None:
    send(hub, [12])
    (initial,) = hub.store.list_groups()
    send(hub, [24])
    (group,) = hub.store.list_groups()
    assert initial.id == group.id
    assert len(group.finding_ids) == 2
    assert [x["line"] for x in group.payload["locations"]] == [12, 24]
    assert group.payload["locations"][-1]["end"] == 25
    assert group.payload["locations"][0]["suppression_reported"]
    assert len(hub.create_tasks()) == 1


@pytest.mark.parametrize("field", ["scope", "driver", "rule", "file", "key"])
def test_context_matters(hub: AppService, field: str) -> None:
    send(hub, [12])
    send(hub, [12], **{field: "other"})
    assert len(hub.store.list_groups()) == 2


def test_collision_keeps_earlier_decision_and_both_new_instances(hub: AppService) -> None:
    send(hub, [12])
    (initial,) = hub.store.list_groups()
    send(hub, [22, 39])
    assert len(hub.correlate_findings()) == 3
    assert hub.store.get_group(initial.id).finding_ids == initial.finding_ids
    assert (
        sum(g.payload.get("identity_review") == "ambiguous" for g in hub.store.list_groups()) >= 2
    )


@pytest.mark.parametrize("cause", ["scope", "key"])
def test_no_trusted_identity(hub: AppService, cause: str) -> None:
    send(hub, [20, 20], **{cause: None})
    assert len(hub.store.list_groups()) == 2
    assert all(g.payload["identity_review"] == "insufficient" for g in hub.store.list_groups())
