"""Decide SARIF continuity using scoped, unique producer identities."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from appsec_remediation_hub.domain.entities import IngestionRun, NormalizedFinding


def locate(findings: list[NormalizedFinding], runs: dict[str, IngestionRun]) -> None:
    """Freeze the identity of correlated rows. Isolate collisions and later uncertain matches."""
    by_key: dict[str, dict[str, list[NormalizedFinding]]] = defaultdict(lambda: defaultdict(list))
    for item in findings:
        if "sarif_identity" not in item.payload:
            continue
        run = runs.get(item.id)
        product = item.payload.get("scope") or item.repository
        if (
            not run
            or not item.payload["sarif_identity"]
            or not item.payload.get("driver")
            or product in {None, "", "unknown"}
            or item.file_path in {None, "", "unknown"}
            or item.source_rule_id in {None, "", "unknown"}
        ):
            item.payload["identity_review"] = "insufficient"
            continue
        by_key[item.fingerprint][run.id].append(item)
    for deliveries in by_key.values():
        ambiguous = False
        ordered = sorted(
            deliveries.values(),
            key=lambda batch: (runs[batch[0].id].started_at, runs[batch[0].id].id),
        )
        for batch in ordered:
            ambiguous = ambiguous or len(batch) != 1
            for item in batch:
                if not item.group_id or "identity_review" not in item.payload:
                    item.payload["identity_review"] = "ambiguous" if ambiguous else "unique"


def location_history(
    items: list[NormalizedFinding], runs: dict[str, IngestionRun]
) -> dict[str, Any]:
    def location(item: NormalizedFinding) -> dict[str, Any]:
        run = runs.get(item.id)
        at = (run.observed_at or run.started_at) if run else item.created_at
        return {
            "finding": item.id,
            "run": run.id if run else None,
            "at": at.isoformat(),
            "uri": item.file_path,
            "line": item.line_range.start if item.line_range else None,
            "end": item.line_range.end if item.line_range else None,
            "suppression_reported": item.payload.get("suppression_reported", False),
        }

    rows = [location(item) for item in items if "sarif_identity" in item.payload]
    if not rows:
        return {}
    return {
        "locations": sorted(rows, key=lambda row: (row["at"], row["finding"])),
        "identity_review": items[0].payload.get("identity_review"),
    }
