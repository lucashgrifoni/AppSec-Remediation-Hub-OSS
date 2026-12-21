"""One decision drives score, explanation and deadline."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import (
    Asset,
    FindingGroup,
    ScoringSignals,
    ThreatIntelSignal,
)
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.domain.ssvc import Exploitation, assess
from appsec_remediation_hub.infrastructure.config import Settings


@pytest.mark.parametrize("probability", [None, 0.09, 0.1, 0.11, 1.0])
def test_probability_and_rank_are_not_public_evidence(probability: float | None) -> None:
    group = FindingGroup(id="one", category=Category.MANUAL, title="example", fingerprint="one")
    result = assess(
        group, Asset(asset_ref="app"), ScoringSignals(epss_score=probability, epss_percentile=0.99)
    )
    assert result.exploitation == Exploitation.NONE


def test_configured_policy_is_explained_and_reproducible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    file = Path("policy.yml")
    hub = AppService(
        Settings(
            database_url="sqlite:///work.db", sla_policy="risk-factor", ssvc_tree_path=str(file)
        )
    )
    source = Path("sample.csv")
    source.write_text(
        "asset_ref,category,severity,title,cve,repository\n"
        "alpha,sca,high,case A,example-1,local/app\n",
        encoding="utf-8",
    )
    run = hub.ingest_file("manual", "csv", source)
    hub.normalize_findings(run.id)
    hub.correlate_findings()
    profile = {
        "exploitation": "none",
        "automatable": "no",
        "technical_impact": "partial",
        "mission_wellbeing": "medium",
        "decision": "act",
    }
    file.write_text(json.dumps({"tree": [profile]}), encoding="utf-8")
    (group,) = hub.score_groups()
    (task,) = hub.create_tasks()
    assert task.due_at == task.created_at + timedelta(days=7)
    assert "epss_score" in group.payload["priority"]["missing"]
    assert group.ssvc_decision == "act"
    factor = next(f for f in group.score_result.factors if f.name == "exploitability")
    assert factor.value == 95
    assert "-> act" in factor.notes
    assert hub.score_groups()[0].payload["priority"] == group.payload["priority"]
    profile["decision"] = "track"
    file.write_text(json.dumps({"tree": [profile]}), encoding="utf-8")
    assert hub.explain_ssvc(group.id).decision.value == "act"
    (updated,) = hub.score_groups()
    assert updated.score < group.score
    assert updated.payload["priority"]["policy"] != group.payload["priority"]["policy"]
    assert hub.store.get_task(task.id).due_at == task.due_at
    (finding,) = hub.store.list_normalized()
    old = datetime.now(UTC).date() - timedelta(days=120)
    hub.store.add_threat_signal(
        ThreatIntelSignal(
            id="ti", cve=finding.cve, epss_score=0.1, epss_percentile=0.6, epss_as_of=old
        )
    )
    (changed,) = hub.score_groups()
    trace = changed.payload["priority"]
    assert trace["signals"]["epss_as_of"] == old.isoformat()
    assert trace["signals"]["epss_percentile"] == 0.6
    assert trace["signals"]["epss_score"] == 0.1
    assert trace["epss_age_days"] >= 120
    assert trace["assessment"]["exploitation"] == "none"
    assert trace["assessment"]["decision"] == changed.ssvc_decision
    report = json.loads(
        hub.generate_report("json", Path("report.json")).read_text(encoding="utf-8")
    )
    assert report["groups"][0]["payload"]["priority"] == trace
