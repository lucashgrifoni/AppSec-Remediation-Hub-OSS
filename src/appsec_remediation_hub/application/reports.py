"""Render a consistent risk snapshot without accessing storage or opening files."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from appsec_remediation_hub.domain.entities import FindingGroup
from appsec_remediation_hub.domain.enums import PriorityClass, TaskStatus
from appsec_remediation_hub.domain.reporting import RiskSnapshot

CSV_COLUMNS = ("group_id", "priority", "score", "owner", "title", "status", "population")


def json_report(snapshot: RiskSnapshot) -> dict[str, Any]:
    return {
        "groups": [g.model_dump(mode="json") for g in snapshot.groups],
        "tasks": [t.model_dump(mode="json") for t in snapshot.tasks],
        "exceptions": [e.model_dump(mode="json") for e in snapshot.exceptions],
        "population": snapshot.population,
        "active_exceptions": snapshot.active_exceptions,
        "missing_owner": snapshot.missing_owner,
        "missing_task": snapshot.missing_task,
        "declarations": snapshot.declarations,
        "legacy_declaration_groups": snapshot.legacy_declarations,
        "coverage": snapshot.coverage.model_dump(mode="json") if snapshot.coverage else None,
    }


def csv_rows(snapshot: RiskSnapshot) -> Iterator[tuple[object, ...]]:
    bucket = {gid: name for name, ids in snapshot.population.items() for gid in ids}
    for group in snapshot.groups:
        yield (
            _csv_safe(group.id),
            _csv_safe(group.priority_class.value),
            group.score,
            _csv_safe(group.owner),
            _csv_safe(group.title),
            group.status.value,
            bucket[group.id],
        )


def markdown_report(snapshot: RiskSnapshot) -> str:
    active = set(snapshot.population["active"])
    groups = [group for group in snapshot.groups if group.id in active]
    tasks = [
        task
        for task in snapshot.tasks
        if task.group_id in active and task.status != TaskStatus.CLOSED
    ]
    critical = [group for group in groups if group.priority_class == PriorityClass.CRITICAL_NOW]
    lines = [
        "# AppSec Remediation Hub Risk Summary",
        "",
        "## Executive Summary",
        "",
        f"- Active groups: {len(groups)}",
        f"- Remediation tasks: {len(tasks)}",
        f"- Critical Now groups: {len(critical)}",
        f"- Active exceptions: {len(snapshot.active_exceptions)}",
    ]
    for label, ids in (
        ("Closed groups", snapshot.population["closed"]),
        ("Awaiting validation", snapshot.population["awaiting_validation"]),
        ("Accepted risk", snapshot.population["accepted_risk"]),
        ("Inconsistent groups", snapshot.population["inconsistent"]),
        ("Active groups without owner", snapshot.missing_owner),
        ("Active groups without task", snapshot.missing_task),
        ("Declaration relations for review", snapshot.declarations),
        ("Historical declaration groups excluded", snapshot.legacy_declarations),
    ):
        if ids:
            lines.append(f"- {label}: {len(ids)}")
    lines.extend(
        [
            "",
            "## Top Risk Groups",
            "",
            "| Group | Priority | Score | Owner | Title |",
            "| --- | --- | ---: | --- | --- |",
        ]
    )
    for group in groups[:5]:
        lines.append(_group_report_row(group))
    lines.extend(
        [
            "",
            "## Next Steps",
            "",
            "- Review Critical Now groups first.",
            "- Attach validation evidence before closing remediation tasks.",
            "- Keep exceptions time-bound and reconciled.",
        ]
    )
    return "\n".join(lines) + "\n"


def _group_report_row(group: FindingGroup) -> str:
    return (
        f"| {group.id} | {group.priority_class.value} | {group.score} | "
        f"{_report_text(group.owner)} | {_report_text(group.title)} |"
    )


# Spreadsheets interpret a cell beginning with any of these as a formula (CWE-1236).
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")

# C0 controls, DEL, and the Unicode bidi marks/embeddings/overrides/isolates, which can
# visually reorder a rendered row so a finding reads as something other than what it is
# (the Trojan Source class, CVE-2021-42574). Written as escapes rather than literals so
# this source file does not itself contain the characters it defends against.
_UNSAFE_DISPLAY_CHARS = frozenset(
    {chr(code) for code in range(0x20)}
    | {chr(0x7F)}
    | {chr(0x200E), chr(0x200F)}  # LRM, RLM
    | {chr(code) for code in range(0x202A, 0x202F)}  # LRE RLE PDF LRO RLO
    | {chr(code) for code in range(0x2066, 0x206A)}  # LRI RLI FSI PDI
)

_REPORT_TEXT_LIMIT = 200


def _csv_safe(value: Any) -> Any:
    """Neutralize spreadsheet formula injection in an exported CSV cell.

    Finding titles are built from attacker-influenceable scanner fields (`cve`,
    `package_name`, `source_rule_id`, `file_path`), and the CSV is the artifact most likely
    to be opened in Excel. Prefixing with an apostrophe keeps the text readable while
    forcing the spreadsheet to treat it as literal data.
    """
    if not isinstance(value, str):
        return value
    if value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _report_text(value: str) -> str:
    """Make an untrusted string safe to render inside a Markdown table cell.

    Applied at render time only — the stored payload keeps the original bytes so the audit
    trail still shows exactly what the scanner reported. Without this, a newline in a title
    terminates the table and injects arbitrary Markdown, and a `|` adds phantom columns.
    """
    cleaned = "".join(" " if char in _UNSAFE_DISPLAY_CHARS else char for char in value)
    cleaned = cleaned.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > _REPORT_TEXT_LIMIT:
        cleaned = cleaned[: _REPORT_TEXT_LIMIT - 1] + "…"
    return cleaned
