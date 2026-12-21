"""Compare local workload cuts without inferring risk reduction from a count."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from appsec_remediation_hub.domain.entities import (
    FindingGroup,
    IngestionRun,
    NormalizedFinding,
    RawFinding,
    RemediationTask,
)
from appsec_remediation_hub.domain.enums import Category, GroupStatus, TaskStatus
from appsec_remediation_hub.domain.lifecycle import ACTIVE_STATES
from appsec_remediation_hub.domain.model import DomainModel


@dataclass(kw_only=True)
class Coverage(DomainModel):
    streams: list[tuple[str, str, str]]
    deliveries: list[str]
    incomplete: list[str]
    last_change: datetime | None

    @classmethod
    def capture(
        cls,
        runs: list[IngestionRun],
        raw: list[RawFinding],
        findings: list[NormalizedFinding],
        changes: list[datetime],
    ) -> Coverage:
        work = [run for run in runs if run.source != "vex"]
        processed = {item.raw_finding_id for item in findings if item.group_id}
        incomplete = {
            r.id
            for r in work
            if not (r.scope and r.producer_run and r.observed_at)
            or r.conflict
            or r.parse_error_count
            or not r.completed_at
        }
        incomplete.update(
            row.ingestion_run_id
            for row in raw
            if row.category != Category.VEX and (row.parse_errors or row.id not in processed)
        )
        return cls(
            streams=sorted({(r.scope or "", r.source, r.source_format) for r in work}),
            deliveries=sorted(run.id for run in work),
            incomplete=sorted(incomplete),
            last_change=max([*changes, *(r.started_at for r in work)], default=None),
        )


@dataclass(kw_only=True)
class RiskCut(DomainModel):
    coverage: Coverage
    groups: list[FindingGroup]
    tasks: list[RemediationTask]
    population: dict[str, list[str]]

    @classmethod
    def from_report(cls, report: dict[str, Any]) -> RiskCut:
        """A report contains other sections beyond the comparison inputs."""
        return cls.model_validate(
            {key: report[key] for key in ("coverage", "groups", "tasks", "population")}
        )

    def active_ids(self) -> set[str]:
        ids = {group.id for group in self.groups}
        seen = [entry for bucket in self.population.values() for entry in bucket]
        active = {group.id for group in self.groups if group.status in ACTIVE_STATES}
        if (
            len(ids) != len(self.groups)
            or len(seen) != len(ids)
            or ids != set(seen)
            or set(self.population["active"]) != active
        ):
            raise ValueError("report population does not match group IDs")
        return active


def compare_cuts(before: RiskCut, after: RiskCut) -> dict[str, Any]:
    old, new = before.coverage, after.coverage
    first = {item.id: item for item in before.groups}
    last = {item.id: item for item in after.groups}
    shared = first.keys() & last.keys()
    left, right = set(old.streams), set(new.streams)
    active = before.active_ids()
    current = after.active_ids()
    blockers = []
    if not left or left != right:
        blockers.append("different or unknown coverage")
    if old.incomplete or new.incomplete:
        blockers.append("missing or partial observations")
    if (
        not set(old.deliveries) <= set(new.deliveries)
        or not old.last_change
        or not new.last_change
        or old.last_change > new.last_change
    ):
        blockers.append("delivery history or chronology changed")
    if first.keys() - last.keys() or any(
        first[k].fingerprint != last[k].fingerprint for k in shared
    ):
        blockers.append("missing or changed group identity")
    closed = {
        t.group_id
        for t in after.tasks
        if t.status == TaskStatus.CLOSED
        and t.validated_evidence_ids
        and t.validated_at
        and t.validated_by
        and t.group_id in shared
        and last[t.group_id].status == GroupStatus.CLOSED
        and t.cycle == last[t.group_id].reopened_count + 1
    }
    return {
        "comparable": not blockers,
        "blockers": blockers,
        "stock": [len(active), len(current)],
        "scope_added": sorted(right - left),
        "scope_removed": sorted(left - right),
        "entries": sorted(current - first.keys()) if not blockers else [],
        "recurrences": sorted(k for k in shared if last[k].reopened_count > first[k].reopened_count)
        if not blockers
        else [],
        "transfers": sorted(k for k in shared if first[k].owner != last[k].owner)
        if not blockers
        else [],
        "validated_closures": sorted(closed & active) if not blockers else [],
        "other_exits": sorted(active - current - closed) if not blockers else [],
        "other_returns": sorted(
            k
            for k in (current - active) & shared
            if last[k].reopened_count == first[k].reopened_count
        )
        if not blockers
        else [],
        "risk_reduction": None,
    }
