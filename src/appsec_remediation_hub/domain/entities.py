"""Domain entities with local invariants."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from appsec_remediation_hub.domain.enums import (
    Category,
    CorrelationOverrideType,
    EvidenceConfidence,
    EvidenceVerdict,
    ExceptionDecisionType,
    ExceptionStatus,
    GroupStatus,
    NormalizedSeverity,
    PriorityClass,
    Subcategory,
    TaskStatus,
)
from appsec_remediation_hub.domain.model import DomainModel, DomainValidationError
from appsec_remediation_hub.domain.value_objects import LineRange, RawPayloadHash, ScoreResult

JsonMap = dict[str, Any]


def _check_epss(score: float | None, percentile: float | None) -> None:
    if any(x is not None and not 0 <= x <= 1 for x in (score, percentile)):
        raise DomainValidationError("EPSS values must be between 0 and 1")


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


@dataclass(kw_only=True)
class RawFinding(DomainModel):
    id: str
    source: str
    source_format: str
    category: Category
    raw_payload_hash: str
    raw_payload: JsonMap
    source_context: JsonMap = field(default_factory=dict)
    ingestion_run_id: str
    parse_errors: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=utc_now)

    def _check(self) -> None:
        RawPayloadHash(value=self.raw_payload_hash)


@dataclass(kw_only=True)
class NormalizedFinding(DomainModel):
    id: str
    raw_finding_id: str
    category: Category
    subcategory: Subcategory = Subcategory.UNKNOWN
    severity: NormalizedSeverity = NormalizedSeverity.UNKNOWN
    asset_ref: str = "unknown"
    repository: str | None = None
    service: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    package_ecosystem: str | None = None
    purl: str | None = None
    cve: str | None = None
    cwe: str | None = None
    cvss_score: float | None = None
    file_path: str | None = None
    line_range: LineRange | None = None
    source_rule_id: str | None = None
    code_snippet_hash: str | None = None
    secret_fingerprint: str | None = None
    secret_type: str | None = None
    fingerprint: str
    payload: JsonMap = field(default_factory=dict)
    group_id: str | None = None
    created_at: datetime = field(default_factory=utc_now)

    def _check(self) -> None:
        if not self.fingerprint:
            raise DomainValidationError("fingerprint must not be empty")


@dataclass(kw_only=True)
class Asset(DomainModel):
    asset_ref: str
    owner: str = "appsec"
    service: str | None = None
    repository: str | None = None
    criticality: int = 3
    internet_exposed: bool = False
    data_sensitivity: str = "medium"
    ssvc_inputs: JsonMap = field(default_factory=dict)
    dependency_manifest: str | None = None

    def _check(self) -> None:
        if not 1 <= self.criticality <= 5:
            raise DomainValidationError("criticality must be between 1 and 5")


@dataclass(kw_only=True)
class Team(DomainModel):
    name: str
    email: str | None = None
    slack: str | None = None


@dataclass(kw_only=True)
class FindingGroup(DomainModel):
    id: str
    title: str
    category: Category
    subcategory: Subcategory = Subcategory.UNKNOWN
    status: GroupStatus = GroupStatus.NEW
    asset_ref: str = "unknown"
    owner: str = "appsec"
    fingerprint: str
    finding_ids: list[str] = field(default_factory=list)
    severity: NormalizedSeverity = NormalizedSeverity.UNKNOWN
    score: int = 0
    priority_class: PriorityClass = PriorityClass.LOW
    score_result: ScoreResult | None = None
    ssvc_decision: str | None = None
    reopened_count: int = 0
    payload: JsonMap = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)

    def _check(self) -> None:
        if not self.fingerprint:
            raise DomainValidationError("fingerprint must not be empty")
        if not 0 <= self.score <= 100 or self.reopened_count < 0:
            raise DomainValidationError("invalid group score or recurrence count")

    @property
    def merged_into(self) -> str | None:
        target = self.payload.get("merged_into")
        return target if isinstance(target, str) and target else None

    def with_score(self, score_result: ScoreResult) -> FindingGroup:
        return self.model_copy(
            update={
                "score": score_result.value,
                "priority_class": score_result.priority_class,
                "score_result": score_result,
                "updated_at": utc_now(),
            }
        )


@dataclass(kw_only=True)
class Evidence(DomainModel):
    id: str
    task_id: str
    evidence_type: str
    path: str
    verdict: EvidenceVerdict = EvidenceVerdict.INCONCLUSIVE
    confidence: EvidenceConfidence = EvidenceConfidence.MEDIUM
    attached_at: datetime = field(default_factory=utc_now)
    group_id: str | None = None
    cycle: int | None = None
    digest: str | None = None
    subject: str | None = None
    attached_by: str | None = None


@dataclass(kw_only=True)
class RemediationTask(DomainModel):
    id: str
    group_id: str
    title: str
    owner: str
    status: TaskStatus = TaskStatus.OPEN
    priority_class: PriorityClass = PriorityClass.LOW
    playbook_id: str = "generic"
    due_at: datetime | None = None
    sla_basis: str | None = None
    policy_baseline: dict[str, str | None] = field(default_factory=dict)
    review_fields: list[str] = field(default_factory=list)
    evidence_confidences: list[EvidenceConfidence] = field(default_factory=list)
    cycle: int = 1
    previous_task_id: str | None = None
    observation_run_id: str | None = None
    validated_evidence_ids: list[str] = field(default_factory=list)
    withdrawn_evidence_ids: list[str] = field(default_factory=list)
    validated_at: datetime | None = None
    validated_by: str | None = None
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)

    def _check(self) -> None:
        if self.cycle < 1:
            raise DomainValidationError("task cycle must be positive")
        if self.status == TaskStatus.CLOSED and self.priority_class == PriorityClass.CRITICAL_NOW:
            if not self.evidence_confidences:
                raise DomainValidationError("Critical Now tasks require evidence before closing")
            if all(
                confidence == EvidenceConfidence.LOW for confidence in self.evidence_confidences
            ):
                raise DomainValidationError(
                    "Critical Now tasks cannot close with only low-confidence evidence"
                )


@dataclass(kw_only=True)
class ExceptionRecord(DomainModel):
    id: str
    group_id: str
    decision_type: ExceptionDecisionType
    status: ExceptionStatus = ExceptionStatus.REQUESTED
    requested_by: str
    reason: str
    subject: str | None = None
    recurrences: int | None = None
    approver: str | None = None
    compensating_control: str | None = None
    expires_at: datetime | None = None
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)

    def _check(self) -> None:
        if (
            self.status in {ExceptionStatus.REQUESTED, ExceptionStatus.APPROVED}
            and self.expires_at is None
        ):
            raise DomainValidationError("exceptions requested or approved must have expires_at")
        if self.approver is not None and self.approver == self.requested_by:
            raise DomainValidationError("exception approver must differ from requester")


@dataclass(kw_only=True)
class IngestionRun(DomainModel):
    id: str
    source: str
    source_format: str
    path: str
    scope: str | None = None
    producer_run: str | None = None
    observed_at: datetime | None = None
    content_hash: str | None = None
    conflict: bool = False
    started_at: datetime = field(default_factory=utc_now)
    completed_at: datetime | None = None
    raw_count: int = 0
    parse_error_count: int = 0

    def _check(self) -> None:
        if self.raw_count < 0 or self.parse_error_count < 0:
            raise DomainValidationError("ingestion counts cannot be negative")
        if self.observed_at is not None and (
            self.observed_at.utcoffset() is None or self.observed_at > self.started_at
        ):
            raise DomainValidationError(
                "observed_at must include a time zone and not be in the future"
            )
        if any(
            value is not None and not value.strip() for value in (self.scope, self.producer_run)
        ):
            raise DomainValidationError("scope and producer_run cannot be blank")
        if self.producer_run and not self.scope:
            raise DomainValidationError("producer_run requires a scope")

    def same_delivery(self, other: IngestionRun) -> bool:
        return bool(self.producer_run) and (
            self.source,
            self.source_format,
            self.scope,
            self.producer_run,
        ) == (other.source, other.source_format, other.scope, other.producer_run)


@dataclass(kw_only=True)
class ThreatIntelSignal(DomainModel):
    id: str
    cve: str
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_as_of: date | None = None
    epss_model_version: str | None = None
    is_in_kev: bool = False
    kev_added_at: datetime | None = None
    kev_known_ransomware: bool = False
    kev_due_date: date | None = None
    ssvc_decision: str | None = None
    ssvc_inputs: JsonMap = field(default_factory=dict)
    cached_at: datetime = field(default_factory=utc_now)

    def _check(self) -> None:
        _check_epss(self.epss_score, self.epss_percentile)


@dataclass(kw_only=True)
class ScoringSignals(DomainModel):
    public_evidence_ref: str | None = None
    kev_observed: bool = False
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_as_of: date | None = None
    epss_model_version: str | None = None
    is_in_kev: bool = False
    kev_known_ransomware: bool = False
    ssvc_decision: str | None = None
    reachability: str | None = None
    package_role: str | None = None
    dependency_scope: str | None = None
    recurrence_count: int = 0
    age_days: int = 0

    def _check(self) -> None:
        _check_epss(self.epss_score, self.epss_percentile)
        if self.recurrence_count < 0 or self.age_days < 0:
            raise DomainValidationError("recurrence count and age cannot be negative")


@dataclass(kw_only=True)
class ScoringProfile(DomainModel):
    severity_weight: int = 25
    exposure_weight: int = 20
    exploitability_weight: int = 20
    asset_data_weight: int = 15
    reachability_weight: int = 10
    recurrence_aging_weight: int = 10
    epss_probability_threshold: float = 0.1
    epss_percentile_threshold: float = 0.9

    def _check(self) -> None:
        _check_epss(self.epss_probability_threshold, self.epss_percentile_threshold)


@dataclass(kw_only=True)
class AuditEvent(DomainModel):
    id: str
    event: str
    subject_type: str
    subject_id: str
    actor: str = "system"
    outcome: str = "success"
    details: JsonMap = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)


@dataclass(kw_only=True)
class CorrelationOverride(DomainModel):
    id: str
    override_type: CorrelationOverrideType
    reason: str
    actor: str = "system"
    left_group_id: str | None = None
    right_group_id: str | None = None
    group_id: str | None = None
    finding_id: str | None = None
    applied: bool = False
    review_reason: str | None = None
    created_at: datetime = field(default_factory=utc_now)

    def _check(self) -> None:
        if not self.reason:
            raise DomainValidationError("override reason must not be empty")
        if self.override_type == CorrelationOverrideType.MERGE and (
            not self.left_group_id or not self.right_group_id
        ):
            raise DomainValidationError("merge override requires left_group_id and right_group_id")
        if self.override_type == CorrelationOverrideType.SPLIT and (
            not self.group_id or not self.finding_id
        ):
            raise DomainValidationError("split override requires group_id and finding_id")
