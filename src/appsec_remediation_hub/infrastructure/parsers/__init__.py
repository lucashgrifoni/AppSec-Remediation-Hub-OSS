"""Input parsers registry."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.infrastructure.parsers import (
    csv,
    cyclonedx,
    gitleaks,
    sarif,
    trivy,
    vex,
)
from appsec_remediation_hub.infrastructure.parsers.safety import IngestInputError

Parser = Callable[[Path, str], list[RawFinding]]

REGISTRY: dict[tuple[str, str], Parser] = {
    ("trivy", "json"): trivy.parse,
    ("semgrep", "sarif"): sarif.parse_semgrep,
    ("codeql", "sarif"): sarif.parse_codeql,
    ("gitleaks", "json"): gitleaks.parse,
    ("manual", "csv"): csv.parse,
    ("cyclonedx", "json"): cyclonedx.parse,
    ("vex", "json"): vex.parse,
}


def supported_pairs() -> list[str]:
    """Human-readable `source/format` pairs, for help text and error messages."""
    return sorted(f"{source}/{source_format}" for source, source_format in REGISTRY)


def supported_sources() -> list[str]:
    return sorted({source for source, _ in REGISTRY})


def parser_for(source: str, source_format: str) -> Parser:
    key = (source.lower(), source_format.lower())
    try:
        return REGISTRY[key]
    except KeyError as exc:
        raise IngestInputError(
            f"unsupported source/format '{source}/{source_format}'. "
            f"Supported: {', '.join(supported_pairs())}"
        ) from exc
