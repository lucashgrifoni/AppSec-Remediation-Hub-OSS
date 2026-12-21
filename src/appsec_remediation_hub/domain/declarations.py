"""Show possible applicability matches without granting authority to a declaration."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from appsec_remediation_hub.domain.entities import NormalizedFinding
from appsec_remediation_hub.domain.enums import Category


def project_declarations(findings: list[NormalizedFinding]) -> list[dict[str, Any]]:
    candidates: dict[tuple[str, str], set[str]] = defaultdict(set)
    states: dict[tuple[str, str, str | None], set[str]] = defaultdict(set)
    rows: list[dict[str, Any]] = []
    for item in findings:
        if item.category != Category.VEX:
            if item.cve and item.group_id:
                for key in (item.asset_ref, item.purl, item.package_name):
                    if key and key != "unknown":
                        candidates[(item.cve, key)].add(item.group_id)
            continue
        name = item.asset_ref if item.asset_ref != "unknown" else None
        fields = {
            **item.payload,
            "product": name,
            "vulnerability": item.cve,
            "version": item.package_version,
        }
        required = ("product", "vulnerability", "version", "status", "issuer", "timestamp")
        missing = [key for key in required if not fields.get(key) or fields[key] == "unknown"]
        rows.append({**fields, "id": item.id, "raw": item.raw_finding_id, "missing": missing})
        if name and item.cve and "status" not in missing and not fields.get("versions"):
            state = str(fields["status"]).casefold()
            state = {"exploitable": "affected", "resolved": "fixed"}.get(state, state)
            states[(item.cve, name, item.package_version)].add(state)
    for row in rows:
        pair = (row["vulnerability"], row["product"])
        row["candidate_groups"] = sorted(candidates.get(pair, set()))
        divergent = len(states.get((*pair, row["version"]), set())) > 1
        row["review"] = "conflict" if divergent and not row.get("versions") else "pending"
    return sorted(rows, key=lambda row: str(row["id"]))
