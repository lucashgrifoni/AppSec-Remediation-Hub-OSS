"""Risk-factor-driven SLA policies.

Two presets:

- ``flat-severity`` (default, backward compatible): the due date comes from the
  priority class alone.
- ``risk-factor`` (optional, BOD-26-04 / SSVC-aligned): the due date comes from the
  SSVC outcome, with ransomware-linked CISA KEV and CISA KEV due dates tightening
  the deadline.

The risk-factor preset is federal-inspired and is NOT a compliance guarantee.
Reference: CISA BOD 26-04 (risk-based remediation timelines).
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from enum import StrEnum

from appsec_remediation_hub.domain.enums import PriorityClass


class SlaPolicyName(StrEnum):
    FLAT_SEVERITY = "flat-severity"
    RISK_FACTOR = "risk-factor"


_FLAT_SLA_DAYS = {
    PriorityClass.CRITICAL_NOW: 7,
    PriorityClass.HIGH: 30,
    PriorityClass.MEDIUM: 60,
    PriorityClass.LOW: 90,
    PriorityClass.DEFERRED: 180,
}

# SSVC outcome -> remediation window in days (risk-based, BOD-26-04-inspired).
_RISK_SLA_DAYS = {"act": 7, "attend": 21, "track*": 45, "track": 90}

# Ransomware-linked KEV collapses to the highest-risk 3-day clock (BOD 26-04).
_RANSOMWARE_KEV_DAYS = 3


def resolve_policy(name: str | None) -> SlaPolicyName:
    """Resolve a policy name, falling back to the safe flat-severity default."""
    try:
        return SlaPolicyName(name) if name else SlaPolicyName.FLAT_SEVERITY
    except ValueError:
        return SlaPolicyName.FLAT_SEVERITY


def compute_due(
    policy: SlaPolicyName,
    priority_class: PriorityClass,
    now: datetime,
    ssvc_decision: str | None = None,
    kev_due_date: date | None = None,
    kev_ransomware: bool = False,
) -> tuple[datetime, str]:
    """Return the SLA due date and a human-readable basis for the chosen policy."""
    if policy is SlaPolicyName.FLAT_SEVERITY:
        days = _FLAT_SLA_DAYS[priority_class]
        return now + timedelta(days=days), f"flat-severity: {priority_class.value} -> {days}d"

    decision = (ssvc_decision or "track").lower()
    days = _RISK_SLA_DAYS.get(decision, _RISK_SLA_DAYS["track"])
    basis = f"risk-factor: SSVC {decision} -> {days}d"
    if kev_ransomware:
        days = min(days, _RANSOMWARE_KEV_DAYS)
        basis = f"risk-factor: ransomware-linked KEV -> {days}d"
    due = now + timedelta(days=days)
    if kev_due_date is not None:
        kev_due = datetime(kev_due_date.year, kev_due_date.month, kev_due_date.day, tzinfo=UTC)
        if kev_due < due:
            due = kev_due
            basis += f"; capped by CISA KEV due date {kev_due_date.isoformat()}"
    return due, basis
