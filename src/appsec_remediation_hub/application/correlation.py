"""Prepare one correlation result before persisting it in the caller's transaction."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from appsec_remediation_hub.domain.correlation import fingerprint_for
from appsec_remediation_hub.domain.entities import (
    CorrelationOverride,
    FindingGroup,
    IngestionRun,
    NormalizedFinding,
    RawFinding,
)
from appsec_remediation_hub.domain.enums import (
    Category,
    CorrelationOverrideType,
    GroupStatus,
    NormalizedSeverity,
)
from appsec_remediation_hub.domain.lifecycle import Lifecycle
from appsec_remediation_hub.domain.locations import locate, location_history
from appsec_remediation_hub.domain.observations import recurrence_run
from appsec_remediation_hub.domain.regrouping import fingerprint_aliases


@dataclass(frozen=True)
class CorrelationBatch:
    entries: list[tuple[FindingGroup, list[NormalizedFinding]]]
    review: list[str]
    recurrences: dict[str, str]


def group_observations(
    by_id: dict[str, FindingGroup],
    overrides: list[CorrelationOverride],
    findings: list[NormalizedFinding],
    deliveries: list[IngestionRun],
    raw_findings: list[RawFinding],
    lifecycle: Lifecycle,
) -> CorrelationBatch:
    existing_groups = list(by_id.values())
    aliases = fingerprint_aliases(existing_groups)
    existing_by_fingerprint = {group.fingerprint: group for group in existing_groups}
    runs = {run.id: run for run in deliveries}
    raw_runs = {raw.id: raw.ingestion_run_id for raw in raw_findings}
    by_finding = {
        item.id: runs[raw_runs[item.raw_finding_id]]
        for item in findings
        if raw_runs.get(item.raw_finding_id) in runs
    }
    locate(findings, by_finding)
    review = [d.id for d in overrides if d.review_reason]
    recurrences: dict[str, str] = {}
    groups = _memberships(findings, overrides, by_id, existing_by_fingerprint, aliases)
    available = _available_ids(by_id, overrides)
    entries: list[tuple[FindingGroup, list[NormalizedFinding]]] = []
    for fingerprint, related in groups.items():
        first = related[0]
        existing = existing_by_fingerprint.get(fingerprint)
        group_id = existing.id if existing else next(available)
        finding_ids = sorted({finding.id for finding in related})
        severity = _max_severity([finding.severity for finding in related])
        payload = dict(existing.payload) if existing else {}
        payload.update(location_history(related, by_finding))
        if payload.get("identity_review") in {"insufficient", "ambiguous"}:
            review.append(group_id)
        payload["sources"] = sorted({item.payload.get("source", "unknown") for item in related})
        if existing:
            group = existing.model_copy(
                update={"finding_ids": finding_ids, "severity": severity, "payload": payload}
            )
            incoming = set(finding_ids).difference(existing.finding_ids)
            if incoming and group.status == GroupStatus.CLOSED:
                observation = recurrence_run(existing, incoming, by_finding)
                if observation is not None:
                    group = lifecycle.transition(
                        group, GroupStatus.REOPENED, "new comparable observation", "system"
                    )
                    group.payload["recurrence_run"] = observation
                    recurrences[group.id] = observation
                else:
                    review.append(group.id)
            entries.append((group, related))
            continue
        group = FindingGroup(
            id=group_id,
            title=_group_title(first),
            category=first.category,
            subcategory=first.subcategory,
            status=GroupStatus.OPEN,
            asset_ref=first.asset_ref,
            owner="appsec",
            fingerprint=fingerprint,
            finding_ids=finding_ids,
            severity=severity,
            payload=payload,
        )
        entries.append((group, related))
    return CorrelationBatch(entries, review, recurrences)


def _memberships(
    findings: list[NormalizedFinding],
    overrides: list[CorrelationOverride],
    by_id: dict[str, FindingGroup],
    existing_by_fingerprint: dict[str, FindingGroup],
    aliases: dict[str, str],
) -> dict[str, list[NormalizedFinding]]:
    split_finding_ids = {
        override.finding_id
        for override in overrides
        if override.override_type == CorrelationOverrideType.SPLIT
        and override.applied
        and override.finding_id
    }
    groups: dict[str, list[NormalizedFinding]] = {}
    for finding in findings:
        fingerprint = fingerprint_for(finding)
        if finding.id in split_finding_ids:
            fingerprint = f"{fingerprint}:split:{finding.id}"
        # Older merges deleted the source group. Keep only memberships
        # confirmed by both records until a reviewer reconciles them.
        elif (
            (previous := by_id.get(finding.group_id or ""))
            and previous.payload.get("merged_group_ids")
            and finding.id in previous.finding_ids
            and fingerprint not in existing_by_fingerprint
        ):
            fingerprint = previous.fingerprint
        groups.setdefault(aliases.get(fingerprint, fingerprint), []).append(finding)
    return groups


def _available_ids(
    by_id: dict[str, FindingGroup], overrides: list[CorrelationOverride]
) -> Iterator[str]:
    reserved = set(by_id)
    reserved.update(d.right_group_id for d in overrides if d.right_group_id)
    number = len(by_id)
    while True:
        number += 1
        candidate = f"FG-{number:03}"
        if candidate not in reserved:
            yield candidate


def _severity_rank(severity: NormalizedSeverity) -> int:
    return {
        NormalizedSeverity.CRITICAL: 5,
        NormalizedSeverity.HIGH: 4,
        NormalizedSeverity.MEDIUM: 3,
        NormalizedSeverity.LOW: 2,
        NormalizedSeverity.INFO: 1,
        NormalizedSeverity.UNKNOWN: 0,
    }[severity]


def _max_severity(severities: list[NormalizedSeverity]) -> NormalizedSeverity:
    return max(severities or [NormalizedSeverity.UNKNOWN], key=_severity_rank)


def _group_title(finding: NormalizedFinding) -> str:
    if finding.category == Category.SCA:
        return f"{finding.cve or 'CVE'} in {finding.package_name or 'dependency'}"
    if finding.category == Category.SECRET:
        return f"Secret exposure: {finding.secret_type or 'secret'}"
    if finding.category == Category.SAST:
        return f"{finding.source_rule_id or 'SAST finding'} in {finding.file_path or 'source'}"
    return str(finding.payload.get("title", f"{finding.category.value} finding"))
