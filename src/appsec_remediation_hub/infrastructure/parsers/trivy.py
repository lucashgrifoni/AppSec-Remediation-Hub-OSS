"""Trivy JSON parser."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from appsec_remediation_hub.application.ids import new_id, stable_hash
from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.parsers.safety import load_json_object, object_list


def parse(path: Path, ingestion_run_id: str) -> list[RawFinding]:
    document = load_json_object(path)
    findings: list[RawFinding] = []
    for result in object_list(document.get("Results"), "Results", path):
        target = str(result.get("Target", document.get("ArtifactName", "unknown")))
        for vulnerability in object_list(result.get("Vulnerabilities"), "Vulnerabilities", path):
            payload: dict[str, Any] = {"target": target, **vulnerability}
            findings.append(
                RawFinding(
                    id=new_id("RAW"),
                    source="trivy",
                    source_format="json",
                    category=Category.SCA,
                    raw_payload_hash=stable_hash(payload),
                    raw_payload=payload,
                    ingestion_run_id=ingestion_run_id,
                )
            )
    return findings
