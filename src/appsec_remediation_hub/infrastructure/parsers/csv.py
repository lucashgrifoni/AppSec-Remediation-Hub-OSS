"""Manual CSV parser."""

from __future__ import annotations

import csv as csv_lib
from pathlib import Path
from typing import Any

from appsec_remediation_hub.application.ids import new_id, stable_hash
from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.parsers.safety import (
    IngestInputError,
    guard_ingest_file,
)


def parse(path: Path, ingestion_run_id: str) -> list[RawFinding]:
    guard_ingest_file(path)
    findings: list[RawFinding] = []
    try:
        # utf-8-sig so a BOM (how Excel saves CSV) does not corrupt the first header.
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            rows = list(csv_lib.DictReader(handle))
    except (OSError, UnicodeDecodeError, csv_lib.Error) as exc:
        raise IngestInputError(f"could not read CSV '{path}': {exc}") from exc
    for index, row in enumerate(rows, start=2):  # row 1 is the header
        if None in row:
            raise IngestInputError(f"'{path}' line {index}: row has more columns than the header")
        payload: dict[str, Any] = {key: value for key, value in row.items() if key is not None}
        findings.append(
            RawFinding(
                id=new_id("RAW"),
                source="manual",
                source_format="csv",
                category=Category.MANUAL,
                raw_payload_hash=stable_hash(payload),
                raw_payload=payload,
                ingestion_run_id=ingestion_run_id,
            )
        )
    return findings
