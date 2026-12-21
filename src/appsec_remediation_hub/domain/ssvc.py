"""Deterministic SSVC decision engine over CISA decision points.

Implements a Stakeholder-Specific Vulnerability Categorization (SSVC) evaluation
using CISA's decision points -- Exploitation, Automatable, Technical Impact, and
Mission & Well-being -- and emits one of CISA's four outcomes (Track, Track*,
Attend, Act) together with the decision path that produced it.

The decision-point *values* are derived deterministically from signals the Hub
already has: KEV or a recorded public evidence reference for Exploitation, severity
and title for Technical Impact, and asset
exposure/criticality/data sensitivity -> Mission & Well-being. The outcome rule is
the project's deterministic, monotonic mapping aligned to CISA's prioritization
intent; it is intentionally replaceable (a custom YAML tree) for teams that
must match CISA's exact published table.

Reference: CISA Stakeholder-Specific Vulnerability Categorization Guide and
calculator (https://www.cisa.gov/ssvc-calculator) -- decision points and outcomes.
The exact CISA outcome table should be validated there before relying on this
built-in mapping for compliance purposes.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from appsec_remediation_hub.domain.entities import Asset, FindingGroup, ScoringSignals
from appsec_remediation_hub.domain.enums import NormalizedSeverity
from appsec_remediation_hub.domain.model import DomainModel


class Exploitation(StrEnum):
    NONE = "none"
    POC = "poc"
    ACTIVE = "active"


class Automatable(StrEnum):
    NO = "no"
    YES = "yes"


class TechnicalImpact(StrEnum):
    PARTIAL = "partial"
    TOTAL = "total"


class MissionWellbeing(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SsvcDecision(StrEnum):
    TRACK = "track"
    TRACK_STAR = "track*"
    ATTEND = "attend"
    ACT = "act"


SsvcTree = dict[tuple[Exploitation, Automatable, TechnicalImpact, MissionWellbeing], SsvcDecision]


@dataclass(kw_only=True)
class SsvcAssessment(DomainModel):
    source: str = "builtin"
    decision: SsvcDecision
    exploitation: Exploitation
    automatable: Automatable
    technical_impact: TechnicalImpact
    mission_wellbeing: MissionWellbeing

    @property
    def path(self) -> str:
        return (
            f"exploitation={self.exploitation.value}, "
            f"automatable={self.automatable.value}, "
            f"technical_impact={self.technical_impact.value}, "
            f"mission_wellbeing={self.mission_wellbeing.value} -> {self.decision.value}"
        )


def _exploitation(signals: ScoringSignals) -> Exploitation:
    if signals.is_in_kev:
        return Exploitation.ACTIVE
    if signals.public_evidence_ref and signals.public_evidence_ref.strip():
        return Exploitation.POC
    return Exploitation.NONE


def _automatable(group: FindingGroup, signals: ScoringSignals) -> Automatable:
    if "rce" in group.title.lower() or signals.kev_known_ransomware:
        return Automatable.YES
    return Automatable.NO


def _technical_impact(group: FindingGroup) -> TechnicalImpact:
    if group.severity == NormalizedSeverity.CRITICAL or "rce" in group.title.lower():
        return TechnicalImpact.TOTAL
    return TechnicalImpact.PARTIAL


def _mission_wellbeing(asset: Asset) -> MissionWellbeing:
    sensitive = asset.data_sensitivity in {"high", "restricted"}
    if asset.internet_exposed and (asset.criticality >= 4 or sensitive):
        return MissionWellbeing.HIGH
    if asset.criticality >= 3 or sensitive or asset.data_sensitivity == "medium":
        return MissionWellbeing.MEDIUM
    return MissionWellbeing.LOW


def decide(
    exploitation: Exploitation,
    automatable: Automatable,
    technical_impact: TechnicalImpact,
    mission_wellbeing: MissionWellbeing,
    tree: SsvcTree | None = None,
) -> SsvcDecision:
    """Map CISA decision points to an outcome (monotonic in exploitation/impact).

    A custom ``tree`` (e.g. CISA's exact published table loaded from YAML) overrides
    the built-in rule for any combination it defines; missing combinations fall back
    to the built-in mapping.
    """
    if tree is not None:
        override = tree.get((exploitation, automatable, technical_impact, mission_wellbeing))
        if override is not None:
            return override
    if exploitation == Exploitation.ACTIVE:
        if mission_wellbeing == MissionWellbeing.HIGH or (
            automatable == Automatable.YES and technical_impact == TechnicalImpact.TOTAL
        ):
            return SsvcDecision.ACT
        if (
            automatable == Automatable.YES
            or technical_impact == TechnicalImpact.TOTAL
            or mission_wellbeing == MissionWellbeing.MEDIUM
        ):
            return SsvcDecision.ATTEND
        return SsvcDecision.TRACK_STAR
    if exploitation == Exploitation.POC:
        if automatable == Automatable.YES and (
            technical_impact == TechnicalImpact.TOTAL or mission_wellbeing == MissionWellbeing.HIGH
        ):
            return SsvcDecision.ATTEND
        if (
            automatable == Automatable.YES
            or technical_impact == TechnicalImpact.TOTAL
            or mission_wellbeing != MissionWellbeing.LOW
        ):
            return SsvcDecision.TRACK_STAR
        return SsvcDecision.TRACK
    if (
        automatable == Automatable.YES
        and technical_impact == TechnicalImpact.TOTAL
        and mission_wellbeing == MissionWellbeing.HIGH
    ):
        return SsvcDecision.ATTEND
    if technical_impact == TechnicalImpact.TOTAL and mission_wellbeing == MissionWellbeing.HIGH:
        return SsvcDecision.TRACK_STAR
    return SsvcDecision.TRACK


def _automatable_value(value: object) -> Automatable:
    # YAML parses an unquoted ``yes``/``no`` as a bool, so accept both forms.
    if isinstance(value, bool):
        return Automatable.YES if value else Automatable.NO
    return Automatable(str(value).lower())


def tree_from_rows(rows: Sequence[Mapping[str, object]]) -> SsvcTree:
    """Build an SSVC lookup tree from YAML-style rows (overrides the built-in rule)."""
    tree: SsvcTree = {}
    for row in rows:
        key = (
            Exploitation(str(row["exploitation"]).lower()),
            _automatable_value(row["automatable"]),
            TechnicalImpact(str(row["technical_impact"]).lower()),
            MissionWellbeing(str(row["mission_wellbeing"]).lower()),
        )
        tree[key] = SsvcDecision(str(row["decision"]).lower())
    return tree


def assess(
    group: FindingGroup, asset: Asset, signals: ScoringSignals, tree: SsvcTree | None = None
) -> SsvcAssessment:
    """Derive CISA decision points from Hub signals and evaluate the outcome."""
    exploitation = _exploitation(signals)
    automatable = _automatable(group, signals)
    technical_impact = _technical_impact(group)
    mission_wellbeing = _mission_wellbeing(asset)
    key = exploitation, automatable, technical_impact, mission_wellbeing
    if tree and key in tree:
        decision, source = tree[key], "custom-tree"
    elif signals.ssvc_decision:
        decision, source = SsvcDecision(signals.ssvc_decision), "asset-policy"
    else:
        decision, source = decide(*key), "builtin"
    return SsvcAssessment(
        decision=decision,
        source=source,
        exploitation=exploitation,
        automatable=automatable,
        technical_impact=technical_impact,
        mission_wellbeing=mission_wellbeing,
    )
