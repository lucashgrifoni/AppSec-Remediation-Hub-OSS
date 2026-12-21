"""Resource limits and safe-failure for untrusted ingestion input.

Scanner reports are the Hub's primary attack surface (see THREAT_MODEL.md). These
helpers bound input size and JSON nesting and convert parse failures into a single
caught error type instead of an unhandled crash. Every parser that reads an
untrusted file should go through ``guard_ingest_file`` or ``load_json_safely``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_INGEST_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_JSON_DEPTH = 200


class IngestInputError(ValueError):
    """An ingestion input is missing, too large, malformed, or unsafe to parse."""


def guard_ingest_file(path: Path, max_bytes: int = MAX_INGEST_BYTES) -> None:
    """Fail safely before reading an untrusted file that is missing or oversized."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise IngestInputError(f"cannot read ingestion file '{path}': {exc}") from exc
    if size > max_bytes:
        raise IngestInputError(
            f"ingestion file '{path}' is {size} bytes, over the {max_bytes}-byte limit"
        )


def load_json_safely(
    path: Path,
    max_bytes: int = MAX_INGEST_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Read and parse JSON from an untrusted file, failing safely on hostile input."""
    guard_ingest_file(path, max_bytes)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise IngestInputError(f"could not parse '{path}': {exc}") from exc
    if _exceeds_depth(document, max_depth):
        raise IngestInputError(f"'{path}' nests deeper than the {max_depth}-level limit")
    return document


def load_json_object(
    path: Path,
    max_bytes: int = MAX_INGEST_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> dict[str, Any]:
    """Read an untrusted JSON file that must hold an object at the top level.

    Guarding the shape here is what keeps a well-formed-but-wrong-shape document — the
    most likely hostile payload — from reaching ``document.get(...)`` in a parser and
    surfacing as an ``AttributeError`` traceback instead of ``IngestInputError``.
    """
    document = load_json_safely(path, max_bytes, max_depth)
    if not isinstance(document, dict):
        raise IngestInputError(
            f"'{path}' must contain a JSON object at the top level, got {_type_name(document)}"
        )
    return document


def object_list(value: Any, field: str, path: Path) -> list[dict[str, Any]]:
    """Read an expected array-of-objects field, failing safely on any other shape.

    A missing or null field is an empty list — scanner reports legitimately omit empty
    sections. Anything present but wrongly shaped is rejected.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise IngestInputError(
            f"'{path}': expected '{field}' to be an array, got {_type_name(value)}"
        )
    items: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise IngestInputError(
                f"'{path}': expected '{field}[{index}]' to be an object, got {_type_name(item)}"
            )
        items.append(item)
    return items


def object_field(value: Any, field: str, path: Path) -> dict[str, Any]:
    """Read an expected nested object, treating a missing value as empty."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise IngestInputError(
            f"'{path}': expected '{field}' to be an object, got {_type_name(value)}"
        )
    return value


def _type_name(value: Any) -> str:
    return {
        type(None): "null",
        bool: "boolean",
        int: "number",
        float: "number",
        str: "string",
        list: "array",
        dict: "object",
    }.get(type(value), type(value).__name__)


def _exceeds_depth(obj: Any, limit: int) -> bool:
    # Iterative walk so a deeply-nested payload cannot exhaust the stack here.
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(node, dict):
            stack.extend((value, depth + 1) for value in node.values())
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in node)
    return False
