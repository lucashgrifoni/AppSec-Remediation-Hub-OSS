"""Minimal OCSF Vulnerability Finding exporter."""

from __future__ import annotations

from appsec_remediation_hub.domain.entities import FindingGroup, NormalizedFinding


def export_findings(
    groups: list[FindingGroup], findings: list[NormalizedFinding]
) -> list[dict[str, object]]:
    by_group: dict[str, list[NormalizedFinding]] = {}
    for finding in findings:
        if finding.group_id:
            by_group.setdefault(finding.group_id, []).append(finding)
    rows: list[dict[str, object]] = []
    for group in groups:
        related = by_group.get(group.id, [])
        rows.append(
            {
                "class_uid": 2002,
                "class_name": "Vulnerability Finding",
                "category_uid": 2,
                "severity": group.severity.value,
                "status": group.status.value,
                "finding": {
                    "uid": group.id,
                    "title": group.title,
                    "desc": group.score_result.reason if group.score_result else group.title,
                },
                "resource": {"uid": group.asset_ref, "owner": group.owner},
                "vulnerabilities": [
                    {"cve": finding.cve, "package": finding.package_name}
                    for finding in related
                    if finding.cve or finding.package_name
                ],
                "risk_score": group.score,
                "priority": group.priority_class.value,
            }
        )
    return rows
