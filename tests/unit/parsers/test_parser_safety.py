from __future__ import annotations

from pathlib import Path

import pytest

from appsec_remediation_hub.infrastructure.parsers.safety import (
    IngestInputError,
    guard_ingest_file,
    load_json_safely,
)
from appsec_remediation_hub.infrastructure.parsers.trivy import parse as parse_trivy


def test_guard_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(IngestInputError):
        guard_ingest_file(tmp_path / "does-not-exist.json")


def test_guard_rejects_oversized_file(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_text("[]", encoding="utf-8")
    with pytest.raises(IngestInputError):
        guard_ingest_file(big, max_bytes=1)


def test_load_json_rejects_malformed(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(IngestInputError):
        load_json_safely(bad)


def test_load_json_rejects_deeply_nested(tmp_path: Path) -> None:
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 50 + "]" * 50, encoding="utf-8")
    with pytest.raises(IngestInputError):
        load_json_safely(deep, max_depth=10)


def test_real_parser_fails_safely_on_garbage(tmp_path: Path) -> None:
    garbage = tmp_path / "trivy.json"
    garbage.write_text("definitely not json", encoding="utf-8")
    with pytest.raises(IngestInputError):
        parse_trivy(garbage, "RUN-1")
