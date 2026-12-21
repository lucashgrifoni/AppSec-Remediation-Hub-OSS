"""Small value objects used by domain entities."""

from __future__ import annotations

from dataclasses import dataclass, field

from appsec_remediation_hub.domain.enums import PriorityClass
from appsec_remediation_hub.domain.model import DomainModel, DomainValidationError


@dataclass(kw_only=True)
class RawPayloadHash(DomainModel):
    value: str

    def _check(self) -> None:
        if not self.value:
            raise DomainValidationError("raw_payload_hash must not be empty")


@dataclass(kw_only=True)
class PURL(DomainModel):
    value: str

    def _check(self) -> None:
        if not self.value.startswith("pkg:"):
            raise DomainValidationError("PURL must start with pkg:")


@dataclass(kw_only=True)
class LineRange(DomainModel):
    start: int
    end: int

    def _check(self) -> None:
        if self.start < 1 or self.end < self.start:
            raise DomainValidationError(
                "line range must start at 1 or later and end at or after start"
            )


@dataclass(kw_only=True)
class ScoreFactor(DomainModel):
    name: str
    weight: int
    value: float
    evidence_ref: str
    notes: str = ""

    def _check(self) -> None:
        if not self.name or not self.evidence_ref:
            raise DomainValidationError("factor name and evidence_ref must not be empty")
        if not 0 <= self.weight <= 100 or not 0 <= self.value <= 100:
            raise DomainValidationError("factor weight and value must be between 0 and 100")


@dataclass(kw_only=True)
class ScoreResult(DomainModel):
    value: int
    factors: list[ScoreFactor] = field(default_factory=list)
    priority_class: PriorityClass
    reason: str

    def _check(self) -> None:
        if not self.reason or not 0 <= self.value <= 100:
            raise DomainValidationError("a score between 0 and 100 and a reason are required")
