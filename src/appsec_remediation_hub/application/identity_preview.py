"""Read-only comparison of current package grouping and proposed identities."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any

from appsec_remediation_hub.application.ports import Queries
from appsec_remediation_hub.domain.correlation import fingerprint_for
from appsec_remediation_hub.domain.entities import NormalizedFinding, RawFinding
from appsec_remediation_hub.domain.enums import Category


def preview_package_groups(
    store: Queries, normalize: Callable[[RawFinding], NormalizedFinding]
) -> list[dict[str, Any]]:
    rows = {raw.id: raw for raw in store.list_raw()}
    runs = {run.id: run for run in store.list_ingestion_runs()}
    findings = {item.id: item for item in store.list_normalized()}
    tasks = store.list_tasks()
    evidence = store.list_evidence()
    exceptions = store.list_exceptions()
    overrides = store.list_correlation_overrides()
    proposals: list[dict[str, Any]] = []
    by_key: dict[str, set[str]] = defaultdict(set)
    for group in sorted(store.list_groups(), key=lambda item: item.id):
        if group.category != Category.SCA:
            continue
        keys: set[str] = set()
        unresolved: list[str] = []
        for fid in group.finding_ids:
            item = findings.get(fid)
            if item is None:
                unresolved.append(fid)
                continue
            if "package_key" not in item.payload:
                raw = rows.get(item.raw_finding_id)
                if not raw or raw.source not in {"trivy", "cyclonedx"}:
                    unresolved.append(fid)
                    continue
                try:
                    item = normalize(raw)
                except (TypeError, ValueError, KeyError, AttributeError, IndexError):
                    unresolved.append(fid)
                    continue
                run = runs.get(raw.ingestion_run_id)
                if run and run.scope:
                    item.payload["scope"] = run.scope
            if item.payload.get("identity_review"):
                unresolved.append(fid)
            key = fingerprint_for(item)
            keys.add(key)
            by_key[key].add(group.id)
        task_ids = {task.id for task in tasks if task.group_id == group.id}
        proposals.append(
            {
                "group_id": group.id,
                "stored_key": group.fingerprint,
                "proposed_keys": sorted(keys),
                "findings": sorted(group.finding_ids),
                "review": sorted(unresolved),
                "tasks": sorted(task_ids),
                "evidence": sorted(ev.id for ev in evidence if ev.task_id in task_ids),
                "exceptions": sorted(ex.id for ex in exceptions if ex.group_id == group.id),
                "overrides": sorted(
                    ov.id
                    for ov in overrides
                    if group.id in {ov.group_id, ov.left_group_id, ov.right_group_id}
                ),
            }
        )
    for row in proposals:
        changes = []
        proposed = row["proposed_keys"]
        if len(proposed) > 1:
            changes.append("split")
        if any(len(by_key[key]) > 1 for key in proposed):
            changes.append("merge")
        if proposed and row["stored_key"] not in proposed:
            changes.append("rekey")
        if row["review"] or row["overrides"]:
            changes.append("review")
        row["changes"] = changes
    return proposals
