from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from appsec_remediation_hub.domain.entities import Asset, FindingGroup, ScoringSignals
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity
from appsec_remediation_hub.domain.scoring import compute_score


@given(
    severity=st.sampled_from(list(NormalizedSeverity)),
    criticality=st.integers(min_value=1, max_value=5),
    internet_exposed=st.booleans(),
    data_sensitivity=st.sampled_from(["low", "medium", "high", "restricted"]),
    epss=st.one_of(st.none(), st.floats(min_value=0.0, max_value=1.0, allow_nan=False)),
    recurrence_count=st.integers(min_value=0, max_value=10),
    age_days=st.integers(min_value=0, max_value=365),
)
def test_compute_score_is_bounded_and_deterministic(
    severity: NormalizedSeverity,
    criticality: int,
    internet_exposed: bool,
    data_sensitivity: str,
    epss: float | None,
    recurrence_count: int,
    age_days: int,
) -> None:
    group = FindingGroup(
        id="FG-PROP",
        title="dependency vulnerability",
        category=Category.SCA,
        fingerprint="fingerprint",
        severity=severity,
        reopened_count=recurrence_count,
    )
    asset = Asset(
        asset_ref="service",
        criticality=criticality,
        internet_exposed=internet_exposed,
        data_sensitivity=data_sensitivity,
    )
    signals = ScoringSignals(
        epss_score=epss,
        epss_percentile=epss,
        recurrence_count=recurrence_count,
        age_days=age_days,
    )

    first = compute_score(group, asset, signals)
    second = compute_score(group, asset, signals)

    assert first.value == second.value
    assert first.priority_class == second.priority_class
    assert 0 <= first.value <= 100
    assert first.reason
