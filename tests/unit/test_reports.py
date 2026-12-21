from __future__ import annotations

from datetime import UTC, datetime, timedelta

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import ExceptionRecord, FindingGroup, RemediationTask
from appsec_remediation_hub.domain.enums import (
    Category,
    ExceptionDecisionType,
    ExceptionStatus,
    NormalizedSeverity,
    PriorityClass,
)
from appsec_remediation_hub.infrastructure.config import Settings


def test_risk_report_markdown_snapshot(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    service.store.add_group(
        FindingGroup(
            id="FG-001",
            title="CVE-2026-0001 in openssl",
            category=Category.SCA,
            fingerprint="fp-1",
            severity=NormalizedSeverity.CRITICAL,
            score=91,
            priority_class=PriorityClass.CRITICAL_NOW,
            owner="payments",
        )
    )
    service.store.add_task(
        RemediationTask(
            id="TASK-001",
            group_id="FG-001",
            title="Remediate CVE-2026-0001",
            owner="payments",
            priority_class=PriorityClass.CRITICAL_NOW,
        )
    )
    service.store.add_exception(
        ExceptionRecord(
            id="EX-001",
            group_id="FG-001",
            decision_type=ExceptionDecisionType.DEFERRED_WITH_MITIGATION,
            status=ExceptionStatus.APPROVED,
            requested_by="developer",
            approver="appsec",
            reason="maintenance window",
            compensating_control="WAF rule enabled",
            expires_at=datetime.now(UTC) + timedelta(days=1),
        )
    )

    report = service.generate_report("markdown", tmp_path / "risk-summary.md")

    assert report.read_text(encoding="utf-8") == (
        "# AppSec Remediation Hub Risk Summary\n"
        "\n"
        "## Executive Summary\n"
        "\n"
        "- Active groups: 1\n"
        "- Remediation tasks: 1\n"
        "- Critical Now groups: 1\n"
        "- Active exceptions: 1\n"
        "\n"
        "## Top Risk Groups\n"
        "\n"
        "| Group | Priority | Score | Owner | Title |\n"
        "| --- | --- | ---: | --- | --- |\n"
        "| FG-001 | critical-now | 91 | payments | CVE-2026-0001 in openssl |\n"
        "\n"
        "## Next Steps\n"
        "\n"
        "- Review Critical Now groups first.\n"
        "- Attach validation evidence before closing remediation tasks.\n"
        "- Keep exceptions time-bound and reconciled.\n"
    )
