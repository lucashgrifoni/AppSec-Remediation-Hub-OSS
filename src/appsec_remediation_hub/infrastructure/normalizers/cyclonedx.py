"""Expand resolved CycloneDX relations without changing the original finding."""

from __future__ import annotations

from appsec_remediation_hub.application.ids import short_hash, stable_hash
from appsec_remediation_hub.application.records import ReferenceCounts as ReferenceCounts
from appsec_remediation_hub.domain.entities import JsonMap, NormalizedFinding, RawFinding
from appsec_remediation_hub.infrastructure.normalizers import sca


def _components(payload: JsonMap) -> dict[str, JsonMap]:
    if "components" in payload:
        return dict(payload["components"])
    # Single-component imports and older reports retain only the first component.
    component = payload.get("component", {})
    ref = component.get("bom-ref")
    return {ref: component} if isinstance(ref, str) and ref.strip() else {}


def normalize_references(
    raw: RawFinding, counts: ReferenceCounts
) -> tuple[list[NormalizedFinding], list[str]]:
    payload = raw.raw_payload
    affects = payload["vulnerability"].get("affects") or []
    components = _components(payload)
    errors = list(raw.parse_errors)
    findings: list[NormalizedFinding] = []
    seen: set[str] = set()
    if not affects:
        counts.missing_affects += 1
        if not errors:
            errors.append("affects: missing or empty list")

    for index, relation in enumerate(affects):
        ref = relation.get("ref")
        component = components.get(ref) if isinstance(ref, str) else None
        if component is None:
            counts.pending += 1
            if "components" not in payload:
                errors.append(f"affects[{index}]: component unavailable in legacy import")
            continue
        key = stable_hash(relation)
        if key in seen:
            counts.duplicates += 1
            continue
        seen.add(key)
        try:
            selected = raw.model_copy(update={"raw_payload": {**payload, "component": component}})
            finding = sca.normalize(selected)
        except (TypeError, ValueError, AttributeError, KeyError, IndexError) as exc:
            counts.pending += 1
            errors.append(f"affects[{index}]: normalize failed: {type(exc).__name__}")
            continue
        # The first relation keeps the historical ID. Each later one has its own resume key.
        if index:
            finding.id = f"NF-{short_hash([raw.id, key])}"
        finding.payload.update(affects=relation, affects_index=index)
        findings.append(finding)
        counts.processed += 1
    return findings, errors
