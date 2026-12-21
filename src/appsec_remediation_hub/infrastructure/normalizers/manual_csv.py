"""Manual CSV normalizer."""

from __future__ import annotations

from appsec_remediation_hub.application.ids import short_hash
from appsec_remediation_hub.domain.entities import NormalizedFinding, RawFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity, Subcategory


def normalize(raw: RawFinding) -> NormalizedFinding:
    payload = raw.raw_payload
    asset_ref = str(payload.get("asset_ref", "manual"))
    category = Category(str(payload.get("category", "manual")))
    severity = _severity(str(payload.get("severity", "medium")))
    title = str(payload.get("title", payload.get("cve", "manual finding")))
    return NormalizedFinding(
        id=f"NF-{short_hash(raw.id)}",
        raw_finding_id=raw.id,
        category=category,
        subcategory=Subcategory.UNKNOWN,
        severity=severity,
        asset_ref=asset_ref,
        repository=str(payload.get("repository", asset_ref)),
        cve=str(payload.get("cve")) if payload.get("cve") else None,
        source_rule_id=title,
        fingerprint=short_hash([asset_ref, category.value, title]),
        payload={"title": title, "source": raw.source},
    )


def _severity(value: str) -> NormalizedSeverity:
    return {
        "critical": NormalizedSeverity.CRITICAL,
        "high": NormalizedSeverity.HIGH,
        "medium": NormalizedSeverity.MEDIUM,
        "low": NormalizedSeverity.LOW,
        "info": NormalizedSeverity.INFO,
    }.get(value.lower(), NormalizedSeverity.UNKNOWN)
