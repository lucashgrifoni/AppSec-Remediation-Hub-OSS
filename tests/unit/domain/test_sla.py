from __future__ import annotations

from datetime import UTC, date, datetime

from appsec_remediation_hub.domain.enums import PriorityClass
from appsec_remediation_hub.domain.sla import SlaPolicyName, compute_due, resolve_policy

_NOW = datetime(2026, 6, 18, tzinfo=UTC)


def test_resolve_policy_defaults_to_flat() -> None:
    assert resolve_policy(None) is SlaPolicyName.FLAT_SEVERITY
    assert resolve_policy("nonsense") is SlaPolicyName.FLAT_SEVERITY
    assert resolve_policy("risk-factor") is SlaPolicyName.RISK_FACTOR


def test_flat_policy_uses_priority_class() -> None:
    due, basis = compute_due(SlaPolicyName.FLAT_SEVERITY, PriorityClass.CRITICAL_NOW, _NOW)
    assert (due - _NOW).days == 7
    assert "flat-severity" in basis


def test_risk_factor_uses_ssvc_outcome_not_only_severity() -> None:
    act_due, _ = compute_due(
        SlaPolicyName.RISK_FACTOR, PriorityClass.LOW, _NOW, ssvc_decision="act"
    )
    track_due, _ = compute_due(
        SlaPolicyName.RISK_FACTOR, PriorityClass.LOW, _NOW, ssvc_decision="track"
    )
    # Same priority class, different SSVC outcome -> different deadline.
    assert (act_due - _NOW).days == 7
    assert (track_due - _NOW).days == 90


def test_ransomware_kev_collapses_to_three_days() -> None:
    due, basis = compute_due(
        SlaPolicyName.RISK_FACTOR,
        PriorityClass.LOW,
        _NOW,
        ssvc_decision="track",
        kev_ransomware=True,
    )
    assert (due - _NOW).days == 3
    assert "ransomware" in basis


def test_kev_due_date_caps_the_deadline() -> None:
    due, basis = compute_due(
        SlaPolicyName.RISK_FACTOR,
        PriorityClass.LOW,
        _NOW,
        ssvc_decision="track",  # would otherwise be 90 days
        kev_due_date=date(2026, 6, 25),
    )
    assert due == datetime(2026, 6, 25, tzinfo=UTC)
    assert "capped by CISA KEV" in basis
