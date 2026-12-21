"""Secret finding normalizer."""

from __future__ import annotations

from appsec_remediation_hub.application.ids import short_hash
from appsec_remediation_hub.domain.entities import NormalizedFinding, RawFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity, Subcategory


def normalize(raw: RawFinding) -> NormalizedFinding:
    payload = raw.raw_payload
    repository = str(payload.get("Repo", payload.get("Repository", "sample/repo")))
    fingerprint = str(payload.get("secret_fingerprint", short_hash(payload)))
    return NormalizedFinding(
        id=f"NF-{short_hash(raw.id)}",
        raw_finding_id=raw.id,
        category=Category.SECRET,
        subcategory=Subcategory.EXPOSED_SECRET,
        severity=NormalizedSeverity.CRITICAL,
        asset_ref=repository,
        repository=repository,
        file_path=str(payload.get("File", "unknown")),
        source_rule_id=str(payload.get("RuleID", "secret")),
        secret_fingerprint=fingerprint,
        secret_type=str(payload.get("Description", payload.get("RuleID", "secret"))),
        fingerprint=short_hash([repository, fingerprint]),
        payload={"source": raw.source, "redacted": True},
    )
