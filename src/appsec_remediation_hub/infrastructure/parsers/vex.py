"""VEX parser for OpenVEX/CycloneDX-like statements."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from appsec_remediation_hub.application.ids import new_id, stable_hash
from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.parsers.safety import load_json_object, object_list


def parse(path: Path, ingestion_run_id: str) -> list[RawFinding]:
    document = load_json_object(path)
    # OpenVEX uses "statements"; CycloneDX-style VEX nests them under "vulnerabilities".
    field = "statements" if "statements" in document else "vulnerabilities"
    statements = object_list(document.get(field), field, path)
    findings: list[RawFinding] = []
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    for index, statement in enumerate(statements):
        payload: dict[str, Any] = dict(statement)
        findings.append(
            RawFinding(
                id=new_id("RAW"),
                source="vex",
                source_format="json",
                category=Category.VEX,
                raw_payload_hash=stable_hash(payload),
                raw_payload=payload,
                source_context={
                    "document": document.get("@id") or document.get("serialNumber"),
                    "issuer": document.get("author") or metadata.get("authors"),
                    "timestamp": document.get("timestamp") or metadata.get("timestamp"),
                    "statement": index,
                },
                ingestion_run_id=ingestion_run_id,
            )
        )
    return findings
