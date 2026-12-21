"""Explainable remediation priority scoring."""

from __future__ import annotations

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
from appsec_remediation_hub.domain.ssvc import SsvcAssessment, assess
from appsec_remediation_hub.domain.value_objects import ScoreFactor, ScoreResult

SEVERITY_BASE = {
    NormalizedSeverity.CRITICAL: 100.0,
    NormalizedSeverity.HIGH: 75.0,
    NormalizedSeverity.MEDIUM: 50.0,
    NormalizedSeverity.LOW: 25.0,
    NormalizedSeverity.INFO: 5.0,
    NormalizedSeverity.UNKNOWN: 15.0,
}


def priority_for_score(score: int) -> PriorityClass:
    if score >= 85:
        return PriorityClass.CRITICAL_NOW
    if score >= 70:
        return PriorityClass.HIGH
    if score >= 40:
        return PriorityClass.MEDIUM
    return PriorityClass.LOW


def compute_score(
    group: FindingGroup,
    asset: Asset,
    signals: ScoringSignals | None = None,
    profile: ScoringProfile | None = None,
    *,
    assessment: SsvcAssessment | None = None,
) -> ScoreResult:
    """Compute a deterministic 0-100 score with factor-level evidence."""

    active_signals = signals or ScoringSignals()
    active_profile = profile or ScoringProfile()
    override_reason = _critical_override_reason(group, asset, active_signals)
    if override_reason is not None:
        return ScoreResult(
            value=100,
            priority_class=PriorityClass.CRITICAL_NOW,
            reason=override_reason,
            factors=[
                ScoreFactor(
                    name="critical_override",
                    weight=100,
                    value=100,
                    evidence_ref=group.id,
                    notes=override_reason,
                )
            ],
        )

    ssvc = assessment or assess(group, asset, active_signals)
    active_signals = active_signals.model_copy(update={"ssvc_decision": ssvc.decision.value})

    factors = [
        ScoreFactor(
            name="severity",
            weight=active_profile.severity_weight,
            value=SEVERITY_BASE[group.severity],
            evidence_ref=group.id,
            notes=f"normalized severity={group.severity.value}",
        ),
        ScoreFactor(
            name="exposure",
            weight=active_profile.exposure_weight,
            value=100.0 if asset.internet_exposed else 35.0,
            evidence_ref=asset.asset_ref,
            notes="internet exposed"
            if asset.internet_exposed
            else "internal or controlled exposure",
        ),
        ScoreFactor(
            name="exploitability",
            weight=active_profile.exploitability_weight,
            value=_exploitability_value(active_signals, active_profile),
            evidence_ref=active_signals.ssvc_decision
            or active_signals.reachability
            or "local-signals",
            notes=_exploitability_notes(active_signals, ssvc),
        ),
        ScoreFactor(
            name="asset_data",
            weight=active_profile.asset_data_weight,
            value=_asset_data_value(asset),
            evidence_ref=asset.asset_ref,
            notes=f"criticality={asset.criticality}, data={asset.data_sensitivity}",
        ),
        ScoreFactor(
            name="reachability",
            weight=active_profile.reachability_weight,
            value=_reachability_value(active_signals),
            evidence_ref=active_signals.dependency_scope or "heuristic",
            notes=f"role={active_signals.package_role or 'unknown'}",
        ),
        ScoreFactor(
            name="recurrence_aging",
            weight=active_profile.recurrence_aging_weight,
            value=min(100.0, (active_signals.recurrence_count * 25.0) + active_signals.age_days),
            evidence_ref=group.id,
            notes=f"reopened={group.reopened_count}, age_days={active_signals.age_days}",
        ),
    ]
    weighted = sum(factor.value * factor.weight for factor in factors)
    weight_total = sum(factor.weight for factor in factors) or 1
    score = max(0, min(100, round(weighted / weight_total)))
    priority = priority_for_score(score)
    return ScoreResult(
        value=score,
        priority_class=priority,
        factors=factors,
        reason=(
            f"{priority.value} from weighted severity, exposure, exploitability, "
            "asset, reachability and aging signals"
        ),
    )


def _critical_override_reason(
    group: FindingGroup, asset: Asset, signals: ScoringSignals
) -> str | None:
    title = group.title.lower()
    if group.category == Category.SECRET and asset.criticality >= 4:
        return "active secret on a critical asset"
    if (
        group.category in {Category.API, Category.SAST}
        and group.subcategory
        in {
            Subcategory.AUTHENTICATION,
            Subcategory.AUTHORIZATION,
        }
        and asset.internet_exposed
    ):
        return "public authentication or authorization weakness"
    if "rce" in title and asset.criticality >= 4:
        return "remote code execution on critical asset"
    if (
        asset.internet_exposed
        and asset.data_sensitivity == "high"
        and group.severity == NormalizedSeverity.CRITICAL
    ):
        return "public exposure of high-sensitivity data path"
    if (
        signals.is_in_kev
        and signals.kev_known_ransomware
        and (asset.internet_exposed or asset.criticality >= 4)
    ):
        return "ransomware-linked CISA KEV vulnerability on a critical or exposed asset"
    if signals.is_in_kev and asset.internet_exposed:
        return "CISA KEV vulnerability on internet-exposed asset"
    return None


def _exploitability_value(signals: ScoringSignals, profile: ScoringProfile | None = None) -> float:
    active_profile = profile or ScoringProfile()
    value = 20.0
    # EPSS probability is an ACTION signal (FIRST guidance): at or above the action
    # threshold it escalates strongly; below it contributes only its raw magnitude.
    if signals.epss_score is not None:
        if signals.epss_score >= active_profile.epss_probability_threshold:
            value = max(value, 60.0 + signals.epss_score * 40.0)
        else:
            value = max(value, signals.epss_score * 100.0)
    # EPSS percentile is a RANKING signal: at or above the ranking threshold it lifts
    # the score; below it only nudges, so it never substitutes for the action signal.
    if signals.epss_percentile is not None:
        if signals.epss_percentile >= active_profile.epss_percentile_threshold:
            value = max(value, 50.0 + signals.epss_percentile * 50.0)
        else:
            value = max(value, 20.0 + signals.epss_percentile * 40.0)
    if signals.is_in_kev:
        value = max(value, 90.0)
    ssvc_floor = {"act": 95.0, "attend": 80.0, "track*": 65.0}.get(signals.ssvc_decision or "", 0.0)
    value = max(value, ssvc_floor)
    return min(100.0, value)


def _exploitability_notes(signals: ScoringSignals, ssvc: SsvcAssessment | None = None) -> str:
    note = "EPSS/KEV/SSVC combined signal"
    if ssvc is not None:
        note += f"; SSVC {ssvc.path}"
    if signals.epss_as_of is not None:
        version = f" {signals.epss_model_version}" if signals.epss_model_version else ""
        note += f" (EPSS{version} as of {signals.epss_as_of.isoformat()})"
    return note


def _asset_data_value(asset: Asset) -> float:
    sensitivity_bonus = {"low": 10.0, "medium": 35.0, "high": 65.0}.get(
        asset.data_sensitivity, 25.0
    )
    return min(100.0, (asset.criticality * 16.0) + sensitivity_bonus)


def _reachability_value(signals: ScoringSignals) -> float:
    value = 30.0
    if signals.dependency_scope == "direct":
        value += 30.0
    if signals.package_role == "runtime":
        value += 35.0
    if signals.package_role in {"dev", "test", "optional"}:
        value -= 20.0
    if signals.reachability == "reachable":
        value = 100.0
    if signals.reachability == "unreachable":
        value = 10.0
    return max(0.0, min(100.0, value))
