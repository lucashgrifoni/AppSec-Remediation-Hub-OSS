"""Domain enumerations shared by use cases and adapters."""

from __future__ import annotations

from enum import StrEnum


class Category(StrEnum):
    SCA = "sca"
    SAST = "sast"
    SECRET = "secret"  # nosec B105
    IAC = "iac"
    CONTAINER = "container"
    DAST = "dast"
    API = "api"
    MANUAL = "manual"
    SBOM = "sbom"
    VEX = "vex"


class Subcategory(StrEnum):
    VULNERABLE_DEPENDENCY = "vulnerable_dependency"
    CODE_WEAKNESS = "code_weakness"
    EXPOSED_SECRET = "exposed_secret"  # nosec B105
    MISCONFIGURATION = "misconfiguration"
    CONTAINER_VULNERABILITY = "container_vulnerability"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class NormalizedSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class PriorityClass(StrEnum):
    CRITICAL_NOW = "critical-now"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    DEFERRED = "deferred"


class GroupStatus(StrEnum):
    NEW = "new"
    TRIAGE_NEEDED = "triage_needed"
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    CLOSED = "closed"
    REOPENED = "reopened"
    ACCEPTED_RISK = "accepted_risk"


class TaskStatus(StrEnum):
    SUPERSEDED = "superseded"
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    VALIDATED = "validated"
    CLOSED = "closed"
    REOPENED = "reopened"


class ExceptionStatus(StrEnum):
    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"


class ExceptionDecisionType(StrEnum):
    DEFERRED_WITH_MITIGATION = "deferred-with-mitigation"
    RISK_ACCEPTED = "risk-accepted"
    NOT_APPLICABLE = "not-applicable"
    FIXED = "fixed"


class EvidenceVerdict(StrEnum):
    PASS = "pass"  # nosec B105
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class EvidenceConfidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CorrelationOverrideType(StrEnum):
    MERGE = "merge"
    SPLIT = "split"
