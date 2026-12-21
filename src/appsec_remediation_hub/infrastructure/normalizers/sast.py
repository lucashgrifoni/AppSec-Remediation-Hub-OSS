"""SARIF/SAST normalizer."""

from __future__ import annotations

import hashlib
from typing import Any

from appsec_remediation_hub.application.ids import short_hash
from appsec_remediation_hub.domain.entities import NormalizedFinding, RawFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity, Subcategory
from appsec_remediation_hub.domain.value_objects import LineRange


def normalize(raw: RawFinding) -> NormalizedFinding:
    payload = raw.raw_payload
    location = _first_location(payload)
    rule = payload.get("rule", {})
    message = payload.get("message", {}).get("text", "")
    line = int(location.get("region", {}).get("startLine", 1))
    file_path = str(location.get("artifactLocation", {}).get("uri", "unknown"))
    rule_id = str(payload.get("ruleId", rule.get("id", "unknown")))
    severity = _severity(rule, payload)
    snippet_hash = hashlib.sha256(str(message).encode("utf-8")).hexdigest()[:16]
    repository = str(payload.get("repository") or "unknown")
    partial = payload.get("partialFingerprints")
    identity = (
        {key: value for key, value in partial.items() if isinstance(value, str) and value.strip()}
        if isinstance(partial, dict)
        else {}
    )
    driver = raw.source_context.get("driver")
    fingerprint = short_hash([raw.source, driver, repository, rule_id, file_path, identity])
    return NormalizedFinding(
        id=f"NF-{short_hash(raw.id)}",
        raw_finding_id=raw.id,
        category=Category.SAST,
        subcategory=_subcategory(rule_id),
        severity=severity,
        asset_ref=repository,
        repository=repository,
        file_path=file_path,
        line_range=LineRange(start=line, end=int(location.get("region", {}).get("endLine", line))),
        source_rule_id=rule_id,
        code_snippet_hash=snippet_hash,
        fingerprint=fingerprint,
        payload={
            "message": message,
            "source": raw.source,
            "sarif_identity": identity,
            "driver": driver,
            "suppression_reported": bool(payload.get("suppressions")),
        },
    )


def _first_location(payload: dict[str, Any]) -> dict[str, Any]:
    locations = payload.get("locations", []) or []
    if not locations:
        return {}
    physical = locations[0].get("physicalLocation", {})
    return physical if isinstance(physical, dict) else {}


def _severity(rule: dict[str, Any], payload: dict[str, Any]) -> NormalizedSeverity:
    text = str(
        payload.get("level")
        or rule.get("defaultConfiguration", {}).get("level")
        or rule.get("properties", {}).get("security-severity")
        or "warning"
    ).lower()
    if text in {"error", "critical"}:
        return NormalizedSeverity.HIGH
    if text in {"warning", "medium"}:
        return NormalizedSeverity.MEDIUM
    if text in {"note", "low"}:
        return NormalizedSeverity.LOW
    return NormalizedSeverity.UNKNOWN


def _subcategory(rule_id: str) -> Subcategory:
    lowered = rule_id.lower()
    if "authz" in lowered or "authorization" in lowered:
        return Subcategory.AUTHORIZATION
    if "authn" in lowered or "authentication" in lowered:
        return Subcategory.AUTHENTICATION
    return Subcategory.CODE_WEAKNESS
