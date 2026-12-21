"""Every parser must reject hostile input as IngestInputError, never as a raw crash.

The pre-existing safety test only covered non-JSON garbage ("definitely not json"), which
fails inside ``json.loads``. The dominant hostile class is *valid JSON of the wrong shape*:
that reached ``document.get(...)`` and surfaced as ``AttributeError``/``TypeError``, i.e. a
traceback, despite the declared safe-failure contract.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from appsec_remediation_hub.infrastructure.parsers import (
    REGISTRY,
    parser_for,
    supported_pairs,
)
from appsec_remediation_hub.infrastructure.parsers.safety import IngestInputError

# Valid JSON, wrong shape. None of these is an object with the expected arrays.
HOSTILE_DOCUMENTS: list[Any] = [
    [],
    ["a", "b"],
    "just a string",
    0,
    12.5,
    None,
    True,
    {"Results": "not-an-array"},
    {"Results": [1, 2, 3]},
    {"runs": "not-an-array"},
    {"runs": [None]},
    {"vulnerabilities": 42},
    {"components": [None]},
    {"statements": "nope"},
    {"findings": {"not": "a list"}},
]

JSON_PAIRS = [
    (source, source_format)
    for source, source_format in REGISTRY
    if source_format in {"json", "sarif"}
]


@pytest.mark.parametrize(("source", "source_format"), JSON_PAIRS)
@pytest.mark.parametrize("document", HOSTILE_DOCUMENTS, ids=lambda d: repr(d)[:24])
def test_json_parsers_reject_hostile_shapes_safely(
    tmp_path: Path, source: str, source_format: str, document: Any
) -> None:
    path = tmp_path / "hostile.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    parser = parser_for(source, source_format)

    try:
        parser(path, "RUN-1")
    except IngestInputError:
        pass  # the declared contract
    except Exception as exc:  # pragma: no cover - this is the regression being pinned
        raise AssertionError(
            f"{source}/{source_format} raised {type(exc).__name__} instead of "
            f"IngestInputError for document {document!r}"
        ) from exc


@pytest.mark.parametrize(("source", "source_format"), JSON_PAIRS)
def test_json_parsers_reject_a_truncated_document(
    tmp_path: Path, source: str, source_format: str
) -> None:
    path = tmp_path / "truncated.json"
    path.write_text('{"Results": [{"Vulnerabilities": [', encoding="utf-8")

    with pytest.raises(IngestInputError):
        parser_for(source, source_format)(path, "RUN-1")


@pytest.mark.parametrize(("source", "source_format"), JSON_PAIRS)
def test_json_parsers_reject_an_empty_file(tmp_path: Path, source: str, source_format: str) -> None:
    path = tmp_path / "empty.json"
    path.write_text("", encoding="utf-8")

    with pytest.raises(IngestInputError):
        parser_for(source, source_format)(path, "RUN-1")


def test_csv_parser_rejects_invalid_utf8(tmp_path: Path) -> None:
    path = tmp_path / "bad.csv"
    path.write_bytes(b"asset_ref,title\n\xff\xfe\x00invalid,x\n")

    with pytest.raises(IngestInputError):
        parser_for("manual", "csv")(path, "RUN-1")


def test_csv_parser_rejects_a_ragged_row(tmp_path: Path) -> None:
    path = tmp_path / "ragged.csv"
    path.write_text("asset_ref,title\na,b,c,d\n", encoding="utf-8")

    with pytest.raises(IngestInputError, match="more columns than the header"):
        parser_for("manual", "csv")(path, "RUN-1")


def test_csv_parser_strips_a_utf8_bom_from_the_first_header(tmp_path: Path) -> None:
    """Excel writes a BOM; without utf-8-sig the first column name is corrupted."""
    path = tmp_path / "bom.csv"
    path.write_bytes(b"\xef\xbb\xbfasset_ref,title\nsvc-a,finding\n")

    findings = parser_for("manual", "csv")(path, "RUN-1")

    assert findings[0].raw_payload["asset_ref"] == "svc-a"


def test_unsupported_source_names_the_supported_pairs() -> None:
    with pytest.raises(IngestInputError) as excinfo:
        parser_for("snyk", "json")

    message = str(excinfo.value)
    assert "snyk/json" in message
    for pair in supported_pairs():
        assert pair in message
