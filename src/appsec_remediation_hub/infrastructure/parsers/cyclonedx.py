"""CycloneDX SBOM parser."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from appsec_remediation_hub.application.ids import new_id, stable_hash
from appsec_remediation_hub.domain.entities import JsonMap, RawFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.parsers.safety import (
    load_json_object,
    object_field,
    object_list,
)


def _entries(parent: JsonMap, field: str, path: Path) -> Iterator[JsonMap]:
    for item in object_list(parent.get(field), field, path):
        yield item
        yield from _entries(item, field, path)


def _index(document: JsonMap, metadata: JsonMap, path: Path) -> dict[str, JsonMap | str]:
    """Resolve only explicit, unique BOM references within this document."""
    index: dict[str, JsonMap | str] = {}
    for parent, field in (
        (document, "components"),
        ({"components": [metadata]}, "components"),
        (document, "services"),
    ):
        for entry in _entries(parent, field, path):
            ref = entry.get("bom-ref")
            if not isinstance(ref, str) or not ref.strip():
                continue
            if ref in index:
                index[ref] = "ambiguous bom-ref"
            elif field == "services":
                index[ref] = "unsupported service"
            elif not isinstance(entry.get("name"), str) or not entry["name"].strip():
                index[ref] = "missing component name"
            else:
                index[ref] = entry
    return index


def _resolve(
    affects: list[JsonMap], index: dict[str, JsonMap | str]
) -> tuple[dict[str, JsonMap], list[str]]:
    components: dict[str, JsonMap] = {}
    errors: list[str] = []
    if not affects:
        errors.append("affects: missing or empty list")
    for position, relation in enumerate(affects):
        ref = relation.get("ref")
        if not isinstance(ref, str) or not ref.strip():
            errors.append(f"affects[{position}]: missing or invalid ref")
            continue
        component = index.get(ref, "unresolved bom-ref")
        if isinstance(component, str):
            errors.append(f"affects[{position}]: {component}")
        else:
            components[ref] = component
    return components, errors


def parse(path: Path, ingestion_run_id: str) -> list[RawFinding]:
    document = load_json_object(path)
    metadata = object_field(document.get("metadata"), "metadata", path)
    root = object_field(metadata.get("component"), "metadata.component", path)
    index = _index(document, root, path)
    target = str(root.get("name", "sbom"))
    findings: list[RawFinding] = []
    for vulnerability in object_list(document.get("vulnerabilities"), "vulnerabilities", path):
        affects = object_list(vulnerability.get("affects"), "affects", path)
        components, errors = _resolve(affects, index)
        payload: dict[str, Any] = {
            "vulnerability": vulnerability,
            "target": target,
        }
        if len(affects) == 1 and components:
            # Keep the original payload and hash for existing single-component imports.
            payload["component"] = next(iter(components.values()))
        else:
            payload["components"] = components
        findings.append(
            RawFinding(
                id=new_id("RAW"),
                source="cyclonedx",
                source_format="json",
                category=Category.SCA,
                raw_payload_hash=stable_hash(payload),
                raw_payload=payload,
                parse_errors=errors,
                ingestion_run_id=ingestion_run_id,
            )
        )
    return findings
