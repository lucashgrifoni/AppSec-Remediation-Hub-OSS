"""Local workspace, report and evidence file operations."""

from __future__ import annotations

import csv
import json
import sys
from collections.abc import Iterable
from hashlib import file_digest
from pathlib import Path
from typing import Any

import yaml

from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.infrastructure.parsers import parser_for
from appsec_remediation_hub.infrastructure.parsers.safety import guard_ingest_file, load_json_object


def read_delivery(
    source: str, source_format: str, path: Path, run_id: str
) -> tuple[str, list[RawFinding]]:
    guard_ingest_file(path)
    parser = parser_for(source, source_format)
    with path.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    return digest, parser(path, run_id)


def samples_directory() -> Path:
    package = Path(__file__).resolve().parents[1]
    bundled = package / "samples"
    return bundled if bundled.is_dir() else package.parents[1] / "samples"


def doctor(database: dict[str, int | str], samples_dir: Path | None) -> list[dict[str, str]]:
    """Return deterministic local environment diagnostics for support."""
    samples_dir = samples_dir or samples_directory()
    checks: list[dict[str, str]] = []
    python_ok = sys.version_info >= (3, 12)
    checks.append(
        {
            "check": "python",
            "status": "pass" if python_ok else "fail",
            "detail": (
                f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
            ),
        }
    )
    db_status = "pass" if database["state"] == "ready" else "fail"
    checks.append({"check": "database", "status": db_status, "detail": str(database["state"])})

    required_samples = {
        "trivy.json",
        "semgrep.sarif",
        "codeql.sarif",
        "gitleaks.json",
        "findings.csv",
        "cyclonedx.json",
        "vex.json",
    }
    missing_samples = sorted(
        sample for sample in required_samples if not (samples_dir / sample).exists()
    )
    checks.append(
        {
            "check": "samples",
            "status": "pass" if not missing_samples else "fail",
            "detail": "all required samples present"
            if not missing_samples
            else ", ".join(missing_samples),
        }
    )
    ownership_path = samples_dir / "ownership.example.yml"
    checks.append(
        {
            "check": "ownership",
            "status": "pass" if ownership_path.exists() else "warn",
            "detail": str(ownership_path),
        }
    )
    checks.append(
        {
            "check": "migrations",
            "status": db_status,
            "detail": f"{database['migration_current']} / {database['migration_head']}",
        }
    )
    return checks


class LocalFiles:
    @staticmethod
    def prepare_workspace(url: str) -> Path:
        path = (
            Path(url.removeprefix("sqlite:///"))
            if url.startswith("sqlite:///")
            else Path(".arh/appsec_hub.db")
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def missing_workspace(url: str) -> bool:
        return url.startswith("sqlite:///") and not Path(url.removeprefix("sqlite:///")).is_file()

    @staticmethod
    def absolute_path(path: Path) -> Path:
        return path.absolute()

    @staticmethod
    def same_path(first: Path, second: Path) -> bool:
        return first.resolve() == second.resolve()

    @staticmethod
    def read_json(path: Path) -> dict[str, Any]:
        return load_json_object(path)

    @staticmethod
    def digest(path: Path) -> str | None:
        try:
            if path.is_file() and path.stat().st_size:
                with path.open("rb") as stream:
                    return file_digest(stream, "sha256").hexdigest()
        except OSError:
            return None
        return None

    @staticmethod
    def read_policy(path: Path) -> dict[str, Any]:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return loaded if isinstance(loaded, dict) else {}

    @staticmethod
    def write_json(path: Path, payload: object) -> None:
        LocalFiles.save_text(path, json.dumps(payload, indent=2))

    @staticmethod
    def save_text(path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    @staticmethod
    def write_csv(path: Path, columns: tuple[str, ...], rows: Iterable[tuple[object, ...]]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(columns)
            writer.writerows(rows)
