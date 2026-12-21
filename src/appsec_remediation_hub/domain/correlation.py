"""Deterministic finding fingerprint and grouping policies."""

from __future__ import annotations

import hashlib
import json

from appsec_remediation_hub.domain.entities import NormalizedFinding
from appsec_remediation_hub.domain.enums import Category


def fingerprint_for(finding: NormalizedFinding) -> str:
    if finding.category == Category.SCA:
        if "package_key" in finding.payload:
            parts = [
                "sca-v2",
                finding.asset_ref,
                finding.payload.get("scope"),
                finding.payload["package_key"],
                finding.cve or finding.source_rule_id,
                finding.payload.get("unscoped_origin"),
            ]
            material = json.dumps(parts, sort_keys=True, separators=(",", ":"))
            return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
        # Historical rows keep their grouping until an explicit migration is reviewed.
        material = "|".join(
            [
                finding.asset_ref,
                finding.package_ecosystem or "unknown",
                finding.package_name or "unknown",
                finding.cve or finding.source_rule_id or "unknown",
            ]
        )
    elif finding.category == Category.SECRET:
        material = "|".join(
            [
                finding.repository or finding.asset_ref,
                finding.secret_fingerprint or "unknown",
                finding.secret_type or "unknown",
            ]
        )
    elif finding.category == Category.SAST:
        if "sarif_identity" in finding.payload:
            discriminator = (
                None if finding.payload.get("identity_review") == "unique" else finding.id
            )
            material = json.dumps(
                ["sarif-v2", finding.fingerprint, discriminator], separators=(",", ":")
            )
            return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
        line = str(finding.line_range.start if finding.line_range else 0)
        material = "|".join(
            [
                finding.repository or finding.asset_ref,
                finding.source_rule_id or "unknown",
                finding.file_path or "unknown",
                line,
                finding.code_snippet_hash or "unknown",
            ]
        )
    else:
        material = "|".join([finding.category.value, finding.asset_ref, finding.fingerprint])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
