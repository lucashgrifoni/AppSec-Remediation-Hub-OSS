from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from appsec_remediation_hub.infrastructure.repositories.store import Store
from appsec_remediation_hub.interfaces.cli.app import app


def test_cli_executes_core_commands_and_filters_audit(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ARH_DATABASE_URL", raising=False)
    runner = CliRunner()
    repo_root = Path(__file__).parents[2]
    trivy = repo_root / "samples" / "trivy.json"
    ownership = repo_root / "samples" / "ownership.example.yml"
    report = tmp_path / "reports" / "risk.md"
    export = tmp_path / "exports" / "findings.ocsf.json"
    github_export = tmp_path / "exports" / "github-issues.json"

    commands = [
        ["init"],
        ["db", "upgrade"],
        ["ingest", "file", "--source", "trivy", "--format", "json", "--path", str(trivy)],
        ["ingestion", "list"],
        ["normalize", "--run", "all"],
        ["correlate"],
        ["route", "--ownership", str(ownership)],
        ["score"],
        ["tasks", "create"],
        ["db", "status"],
        ["doctor", "--samples", str(repo_root / "samples")],
        ["groups", "list"],
        ["tasks", "list"],
        ["exceptions", "list"],
        ["audit", "list", "--since", "1d", "--action", "findings.correlate"],
        ["report", "risk", "--format", "markdown", "--out", str(report)],
        ["export", "findings", "--format", "ocsf-json", "--out", str(export)],
        [
            "sync",
            "github-issues",
            "--repo",
            "lucashgrifoni/AppSec-Remediation-Hub",
            "--out",
            str(github_export),
        ],
    ]
    for command in commands:
        result = runner.invoke(app, command)
        assert result.exit_code == 0, result.output

    store = Store(f"sqlite:///{tmp_path / '.arh/appsec_hub.db'}")
    groups = store.list_groups()
    task = store.list_tasks()[0]
    evidence = tmp_path / "reports" / "clean.sarif"
    evidence.write_text("{}", encoding="utf-8")

    merge = runner.invoke(
        app,
        ["groups", "merge", groups[0].id, groups[1].id, "--reason", "same patch window"],
    )
    recorrelate = runner.invoke(app, ["correlate"])
    merged_group = next(group for group in store.list_groups() if len(group.finding_ids) > 1)
    split = runner.invoke(
        app,
        [
            "groups",
            "split",
            merged_group.id,
            "--finding",
            merged_group.finding_ids[0],
            "--reason",
            "different exploitability",
        ],
    )
    show_group = runner.invoke(app, ["groups", "show", groups[0].id])
    explain_score = runner.invoke(
        app, ["groups", "explain-score", groups[0].id, "--format", "json"]
    )
    show_task = runner.invoke(app, ["tasks", "show", task.id])
    attach = runner.invoke(
        app,
        [
            "evidence",
            "attach",
            "--task",
            task.id,
            "--type",
            "scan",
            "--path",
            str(evidence),
            "--confidence",
            "high",
        ],
    )
    validate = runner.invoke(app, ["tasks", "validate", task.id])
    close = runner.invoke(app, ["tasks", "close", task.id])
    reaped = runner.invoke(app, ["tasks", "reaped"])
    request_exception = runner.invoke(
        app,
        [
            "exceptions",
            "request",
            "--group",
            groups[2].id,
            "--type",
            "deferred-with-mitigation",
            "--expires",
            (datetime.now(UTC) + timedelta(days=1)).isoformat(),
            "--reason",
            "maintenance window",
            "--requester",
            "developer",
        ],
    )
    exception_id = store.list_exceptions()[0].id
    approve_exception = runner.invoke(
        app,
        [
            "exceptions",
            "approve",
            exception_id,
            "--approver",
            "security-lead",
            "--control",
            "temporary WAF rule",
        ],
    )
    reconcile = runner.invoke(app, ["exceptions", "reconcile"])

    assert merge.exit_code == 0, merge.output
    assert recorrelate.exit_code == 0, recorrelate.output
    assert split.exit_code == 0, split.output
    assert show_group.exit_code == 0, show_group.output
    assert explain_score.exit_code == 0, explain_score.output
    assert show_task.exit_code == 0, show_task.output
    assert attach.exit_code == 0, attach.output
    assert validate.exit_code == 0, validate.output
    assert close.exit_code == 0, close.output
    assert reaped.exit_code == 0, reaped.output
    assert request_exception.exit_code == 0, request_exception.output
    assert approve_exception.exit_code == 0, approve_exception.output
    assert reconcile.exit_code == 0, reconcile.output
    assert report.exists()
    assert export.exists()
    assert github_export.exists()
