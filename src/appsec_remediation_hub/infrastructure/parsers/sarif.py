"""SARIF parser for Semgrep and CodeQL."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from appsec_remediation_hub.application.ids import new_id, stable_hash
from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.parsers.safety import (
    load_json_object,
    object_field,
    object_list,
)


def parse_semgrep(path: Path, ingestion_run_id: str) -> list[RawFinding]:
    return _parse(path, ingestion_run_id, "semgrep")


def parse_codeql(path: Path, ingestion_run_id: str) -> list[RawFinding]:
    return _parse(path, ingestion_run_id, "codeql")


def _parse(path: Path, ingestion_run_id: str, source: str) -> list[RawFinding]:
    document = load_json_object(path)
    findings: list[RawFinding] = []
    for ordinal, run in enumerate(object_list(document.get("runs"), "runs", path)):
        rules = _rules_by_id(run, path)
        tool = object_field(run.get("tool"), "runs[].tool", path)
        driver = object_field(tool.get("driver"), "runs[].tool.driver", path)
        for result in object_list(run.get("results"), "results", path):
            nested_rule = object_field(result.get("rule"), "results[].rule", path)
            rule_id = str(result.get("ruleId", nested_rule.get("id", "unknown")))
            payload: dict[str, Any] = {"rule": rules.get(rule_id, {}), **result}
            findings.append(
                RawFinding(
                    id=new_id("RAW"),
                    source=source,
                    source_format="sarif",
                    source_context={
                        "driver": driver.get("name"),
                        "ordinal": ordinal,
                        "version": document.get("version"),
                    },
                    category=Category.SAST,
                    raw_payload_hash=stable_hash(payload),
                    raw_payload=payload,
                    ingestion_run_id=ingestion_run_id,
                )
            )
    return findings


def _rules_by_id(run: dict[str, Any], path: Path) -> dict[str, dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    tool = object_field(run.get("tool"), "runs[].tool", path)
    driver = object_field(tool.get("driver"), "runs[].tool.driver", path)
    for rule in object_list(driver.get("rules"), "runs[].tool.driver.rules", path):
        rules[str(rule.get("id", "unknown"))] = rule
    return rules
