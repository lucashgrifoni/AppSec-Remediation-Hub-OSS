"""Only comparable measurements can supply evidence of recurrence."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from appsec_remediation_hub.domain.entities import FindingGroup, IngestionRun


def recurrence_run(
    group: FindingGroup, incoming_ids: set[str], by_finding: Mapping[str, IngestionRun]
) -> str | None:
    """A timestamp on the group or its import is not an observation timestamp."""
    closed_at = group.payload.get("closed_at")
    if not isinstance(closed_at, str):
        return None
    try:
        cutoff = datetime.fromisoformat(closed_at)
    except ValueError:
        return None
    if cutoff.utcoffset() is None:
        return None
    baselines = {
        (run.source, run.source_format, run.scope)
        for fid in group.finding_ids
        if (run := by_finding.get(fid))
        and run.scope
        and run.producer_run
        and not run.conflict
        and run.observed_at
        and run.observed_at <= cutoff
    }
    candidates = [
        (run.observed_at, run.id)
        for fid in incoming_ids
        if (run := by_finding.get(fid))
        and run.producer_run
        and not run.conflict
        and run.observed_at
        and run.observed_at > cutoff
        and (run.source, run.source_format, run.scope) in baselines
    ]
    return max(candidates)[1] if candidates else None
