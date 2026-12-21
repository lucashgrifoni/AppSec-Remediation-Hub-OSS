from __future__ import annotations

import json

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import FindingGroup, RemediationTask
from appsec_remediation_hub.domain.enums import Category, PriorityClass
from appsec_remediation_hub.infrastructure.config import Settings


def test_github_issues_dry_run_writes_issue_payloads(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    service.store.add_group(
        FindingGroup(
            id="FG-001",
            title="CVE in openssl",
            category=Category.SCA,
            fingerprint="fp-1",
            priority_class=PriorityClass.HIGH,
            score=75,
            owner="payments",
        )
    )
    service.store.add_task(
        RemediationTask(
            id="TASK-001",
            group_id="FG-001",
            title="Remediate CVE in openssl",
            owner="payments",
            priority_class=PriorityClass.HIGH,
            playbook_id="vulnerable_dependency",
        )
    )

    out = service.sync_github_issues(
        repo="lucashgrifoni/AppSec-Remediation-Hub",
        out=tmp_path / "issues.json",
        dry_run=True,
    )
    payload = json.loads(out.read_text(encoding="utf-8"))

    assert payload["dry_run"] is True
    assert payload["issues"][0]["title"] == "[high] Remediate CVE in openssl"
    assert "priority:high" in payload["issues"][0]["labels"]
