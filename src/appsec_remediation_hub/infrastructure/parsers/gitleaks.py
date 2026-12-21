"""Gitleaks parser that never persists raw secret values."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from appsec_remediation_hub.application.ids import new_id, stable_hash
from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.parsers.safety import (
    IngestInputError,
    load_json_safely,
    object_list,
)


def parse(path: Path, ingestion_run_id: str) -> list[RawFinding]:
    # Gitleaks emits a bare array; some wrappers nest it under "findings".
    document = load_json_safely(path)
    if isinstance(document, list):
        rows = object_list(document, "findings", path)
    elif isinstance(document, dict):
        rows = object_list(document.get("findings"), "findings", path)
    else:
        raise IngestInputError(
            f"'{path}' must contain a gitleaks array or an object with 'findings'"
        )
    findings: list[RawFinding] = []
    for row in rows:
        secret_value = str(row.get("Secret", ""))
        fingerprint = str(row.get("Fingerprint") or stable_hash(secret_value)[:24])
        sanitized: dict[str, Any] = {
            key: value
            for key, value in row.items()
            if key.lower() not in {"secret", "match", "line"}
        }
        sanitized["secret_fingerprint"] = fingerprint
        findings.append(
            RawFinding(
                id=new_id("RAW"),
                source="gitleaks",
                source_format="json",
                category=Category.SECRET,
                raw_payload_hash=stable_hash(sanitized),
                raw_payload=sanitized,
                ingestion_run_id=ingestion_run_id,
            )
        )
    return findings
