from __future__ import annotations

from datetime import date

import pytest

from appsec_remediation_hub.domain.entities import (
    Asset,
    FindingGroup,
    ScoringProfile,
    ScoringSignals,
)
from appsec_remediation_hub.domain.enums import (
    Category,
    NormalizedSeverity,
    PriorityClass,
    Subcategory,
)
from appsec_remediation_hub.domain.scoring import (
    _asset_data_value,
    _exploitability_value,
    _reachability_value,
    compute_score,
    priority_for_score,
)


def test_score_is_deterministic_and_bounded() -> None:
    group = FindingGroup(
        id="FG-1",
        title="CVE in package",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.HIGH,
    )
    asset = Asset(asset_ref="app", criticality=3, internet_exposed=False)

    first = compute_score(group, asset, ScoringSignals(epss_percentile=0.2))
    second = compute_score(group, asset, ScoringSignals(epss_percentile=0.2))

    assert first.value == second.value
    assert 0 <= first.value <= 100
    assert first.factors


def test_kev_on_internet_exposed_asset_is_critical_now() -> None:
    group = FindingGroup(
        id="FG-1",
        title="Known exploited CVE",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.HIGH,
    )
    asset = Asset(asset_ref="app", criticality=3, internet_exposed=True)

    result = compute_score(group, asset, ScoringSignals(is_in_kev=True))

    assert result.priority_class == PriorityClass.CRITICAL_NOW
    assert result.value == 100


def test_ransomware_linked_kev_on_critical_asset_triggers_override() -> None:
    group = FindingGroup(
        id="FG-1",
        title="CVE in package",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.MEDIUM,
    )
    asset = Asset(asset_ref="app", criticality=4, internet_exposed=False)

    result = compute_score(group, asset, ScoringSignals(is_in_kev=True, kev_known_ransomware=True))

    assert result.priority_class == PriorityClass.CRITICAL_NOW
    assert result.value == 100


def test_high_epss_scores_higher_than_low_epss() -> None:
    group = FindingGroup(
        id="FG-1",
        title="CVE in package",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.MEDIUM,
    )
    asset = Asset(asset_ref="app", criticality=3)

    low = compute_score(group, asset, ScoringSignals(epss_percentile=0.05))
    high = compute_score(group, asset, ScoringSignals(epss_percentile=0.90))

    assert high.value > low.value


def test_priority_thresholds_are_stable() -> None:
    assert priority_for_score(85) == PriorityClass.CRITICAL_NOW
    assert priority_for_score(70) == PriorityClass.HIGH
    assert priority_for_score(40) == PriorityClass.MEDIUM
    assert priority_for_score(39) == PriorityClass.LOW


def test_secret_on_critical_asset_triggers_override() -> None:
    group = FindingGroup(
        id="FG-1",
        title="API key",
        category=Category.SECRET,
        fingerprint="abc",
        severity=NormalizedSeverity.MEDIUM,
    )
    asset = Asset(asset_ref="app", criticality=4)

    result = compute_score(group, asset)

    assert result.value == 100
    assert result.factors[0].name == "critical_override"


def test_public_auth_weakness_triggers_override() -> None:
    group = FindingGroup(
        id="FG-1",
        title="missing authorization",
        category=Category.SAST,
        subcategory=Subcategory.AUTHORIZATION,
        fingerprint="abc",
        severity=NormalizedSeverity.HIGH,
    )
    asset = Asset(asset_ref="api", internet_exposed=True)

    result = compute_score(group, asset)

    assert result.priority_class == PriorityClass.CRITICAL_NOW


def test_rce_on_critical_asset_triggers_override() -> None:
    group = FindingGroup(
        id="FG-1",
        title="RCE in template engine",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.HIGH,
    )
    asset = Asset(asset_ref="api", criticality=4)

    assert compute_score(group, asset).priority_class == PriorityClass.CRITICAL_NOW


def test_public_high_sensitivity_critical_finding_triggers_override() -> None:
    group = FindingGroup(
        id="FG-1",
        title="SQL injection",
        category=Category.SAST,
        fingerprint="abc",
        severity=NormalizedSeverity.CRITICAL,
    )
    asset = Asset(asset_ref="api", internet_exposed=True, data_sensitivity="high")

    assert compute_score(group, asset).priority_class == PriorityClass.CRITICAL_NOW


def test_exploitability_uses_epss_kev_and_ssvc() -> None:
    # EPSS probability 0.7 is above the action threshold -> strong action signal.
    assert _exploitability_value(ScoringSignals(epss_score=0.7)) == pytest.approx(88.0)
    assert _exploitability_value(ScoringSignals(is_in_kev=True)) == 90.0
    assert _exploitability_value(ScoringSignals(ssvc_decision="act")) == 95.0
    assert _exploitability_value(ScoringSignals(ssvc_decision="attend")) == 80.0
    assert _exploitability_value(ScoringSignals(ssvc_decision="track*")) == 65.0
    assert _exploitability_value(ScoringSignals(ssvc_decision="track")) == 20.0


def test_exploitability_separates_probability_and_percentile() -> None:
    # Probability below the action threshold contributes only its raw magnitude.
    assert _exploitability_value(ScoringSignals(epss_score=0.02)) == 20.0
    # Probability at/above the action threshold escalates strongly.
    assert _exploitability_value(ScoringSignals(epss_score=0.5)) == pytest.approx(80.0)
    # The same numeric value as a percentile is only a ranking nudge, not an action signal.
    assert _exploitability_value(ScoringSignals(epss_percentile=0.5)) == pytest.approx(40.0)
    # Percentile only lifts strongly once it crosses the ranking threshold.
    assert _exploitability_value(ScoringSignals(epss_percentile=0.95)) == pytest.approx(97.5)


def test_exploitability_thresholds_are_configurable() -> None:
    lenient_percentile = ScoringProfile(epss_percentile_threshold=0.4)
    assert _exploitability_value(
        ScoringSignals(epss_percentile=0.5), lenient_percentile
    ) == pytest.approx(75.0)
    lenient_probability = ScoringProfile(epss_probability_threshold=0.01)
    assert _exploitability_value(
        ScoringSignals(epss_score=0.05), lenient_probability
    ) == pytest.approx(62.0)


def test_epss_as_of_is_surfaced_in_score_explanation() -> None:
    group = FindingGroup(
        id="FG-1",
        title="CVE in package",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.MEDIUM,
    )
    asset = Asset(asset_ref="app", criticality=3)
    signals = ScoringSignals(
        epss_score=0.5, epss_as_of=date(2026, 6, 17), epss_model_version="v2026.06.17"
    )

    result = compute_score(group, asset, signals)
    exploitability = next(factor for factor in result.factors if factor.name == "exploitability")

    assert "2026-06-17" in exploitability.notes
    assert "v2026.06.17" in exploitability.notes


def test_compute_score_derives_and_surfaces_ssvc_decision() -> None:
    group = FindingGroup(
        id="FG-1",
        title="vulnerable dependency",
        category=Category.SCA,
        fingerprint="abc",
        severity=NormalizedSeverity.HIGH,
    )
    asset = Asset(asset_ref="app", criticality=3, internet_exposed=False)

    result = compute_score(group, asset, ScoringSignals(epss_score=0.5))
    exploitability = next(factor for factor in result.factors if factor.name == "exploitability")

    assert "SSVC" in exploitability.notes
    assert "->" in exploitability.notes


def test_asset_data_and_reachability_branches_are_bounded() -> None:
    assert _asset_data_value(Asset(asset_ref="low", criticality=1, data_sensitivity="low")) == 26.0
    assert _asset_data_value(Asset(asset_ref="unknown", data_sensitivity="restricted")) == 73.0
    assert (
        _reachability_value(ScoringSignals(dependency_scope="direct", package_role="runtime"))
        == 95.0
    )
    assert _reachability_value(ScoringSignals(package_role="dev")) == 10.0
    assert _reachability_value(ScoringSignals(reachability="reachable")) == 100.0
    assert _reachability_value(ScoringSignals(reachability="unreachable")) == 10.0
