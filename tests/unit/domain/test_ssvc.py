from __future__ import annotations

from appsec_remediation_hub.domain.entities import Asset, FindingGroup, ScoringSignals
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity
from appsec_remediation_hub.domain.ssvc import (
    Automatable,
    Exploitation,
    MissionWellbeing,
    SsvcDecision,
    TechnicalImpact,
    assess,
    decide,
    tree_from_rows,
)


def _group(title: str = "vulnerable dependency", severity=NormalizedSeverity.HIGH) -> FindingGroup:
    return FindingGroup(
        id="FG-1", title=title, category=Category.SCA, fingerprint="abc", severity=severity
    )


def test_decide_active_high_mission_is_act() -> None:
    assert (
        decide(Exploitation.ACTIVE, Automatable.YES, TechnicalImpact.TOTAL, MissionWellbeing.HIGH)
        == SsvcDecision.ACT
    )


def test_decide_none_low_is_track() -> None:
    assert (
        decide(Exploitation.NONE, Automatable.NO, TechnicalImpact.PARTIAL, MissionWellbeing.LOW)
        == SsvcDecision.TRACK
    )


def test_decide_active_low_is_track_star() -> None:
    assert (
        decide(Exploitation.ACTIVE, Automatable.NO, TechnicalImpact.PARTIAL, MissionWellbeing.LOW)
        == SsvcDecision.TRACK_STAR
    )


def test_decide_poc_automatable_total_is_attend() -> None:
    assert (
        decide(Exploitation.POC, Automatable.YES, TechnicalImpact.TOTAL, MissionWellbeing.LOW)
        == SsvcDecision.ATTEND
    )


def test_decide_outcomes_are_monotonic_in_exploitation() -> None:
    # Holding the other points fixed, escalating exploitation never lowers urgency.
    order = {
        SsvcDecision.TRACK: 0,
        SsvcDecision.TRACK_STAR: 1,
        SsvcDecision.ATTEND: 2,
        SsvcDecision.ACT: 3,
    }
    for automatable in Automatable:
        for impact in TechnicalImpact:
            for mission in MissionWellbeing:
                ranks = [
                    order[decide(exp, automatable, impact, mission)]
                    for exp in (Exploitation.NONE, Exploitation.POC, Exploitation.ACTIVE)
                ]
                assert ranks == sorted(ranks)


def test_assess_active_kev_on_critical_exposed_asset_is_act() -> None:
    group = _group(title="rce in parser", severity=NormalizedSeverity.CRITICAL)
    asset = Asset(asset_ref="api", criticality=5, internet_exposed=True, data_sensitivity="high")

    result = assess(group, asset, ScoringSignals(is_in_kev=True))

    assert result.exploitation == Exploitation.ACTIVE
    assert result.decision == SsvcDecision.ACT
    assert "-> act" in result.path


def test_assess_quiet_low_value_finding_is_track() -> None:
    group = _group(severity=NormalizedSeverity.LOW)
    asset = Asset(asset_ref="internal", criticality=1, internet_exposed=False)

    result = assess(group, asset, ScoringSignals())

    assert result.exploitation == Exploitation.NONE
    assert result.decision == SsvcDecision.TRACK


def test_assess_recorded_public_evidence() -> None:
    signals = ScoringSignals(epss_score=0.5, public_evidence_ref="review-1")
    result = assess(_group(), Asset(asset_ref="app", criticality=2), signals)

    assert result.exploitation == Exploitation.POC


def test_custom_tree_overrides_builtin_decision() -> None:
    rows = [
        {
            "exploitation": "none",
            "automatable": "no",
            "technical_impact": "partial",
            "mission_wellbeing": "low",
            "decision": "act",
        }
    ]
    tree = tree_from_rows(rows)
    points = (Exploitation.NONE, Automatable.NO, TechnicalImpact.PARTIAL, MissionWellbeing.LOW)

    assert decide(*points) == SsvcDecision.TRACK
    assert decide(*points, tree) == SsvcDecision.ACT


def test_tree_from_rows_accepts_yaml_bool_automatable() -> None:
    rows = [
        {
            "exploitation": "active",
            "automatable": True,
            "technical_impact": "total",
            "mission_wellbeing": "high",
            "decision": "act",
        }
    ]
    tree = tree_from_rows(rows)
    key = (Exploitation.ACTIVE, Automatable.YES, TechnicalImpact.TOTAL, MissionWellbeing.HIGH)

    assert tree[key] == SsvcDecision.ACT
