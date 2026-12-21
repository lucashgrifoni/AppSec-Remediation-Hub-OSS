"""Root Typer application exposed as the `arh` console script."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from appsec_remediation_hub import __version__
from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.bootstrap import build_service, source_formats
from appsec_remediation_hub.domain.enums import (
    EvidenceConfidence,
    EvidenceVerdict,
    ExceptionDecisionType,
    PriorityClass,
)

SUPPORTED_SOURCES = source_formats()

app = typer.Typer(
    name="arh",
    help=(
        "AppSec Remediation Hub manages remediation work from existing reports. Ingest, "
        "normalize, correlate, score, route, tasks, evidence, exceptions and reports."
    ),
    no_args_is_help=True,
    # Expected domain failures are rendered by _cli_error; a Rich traceback for them
    # leaked the maintainer's absolute paths and source lines to end users.
    pretty_exceptions_enable=False,
)
db_app = typer.Typer(help="Database lifecycle commands.")
ingest_app = typer.Typer(help="Ingest scanner or manual files.")
ingestion_app = typer.Typer(help="List ingestion runs.")
groups_app = typer.Typer(help="Inspect and manage finding groups.")
tasks_app = typer.Typer(help="Manage remediation tasks.")
exceptions_app = typer.Typer(help="Manage governed exceptions.")
evidence_app = typer.Typer(help="Attach and validate evidence.")
report_app = typer.Typer(help="Generate reports.")
export_app = typer.Typer(help="Export normalized data.")
audit_app = typer.Typer(help="Inspect audit events.")
sync_app = typer.Typer(help="Synchronize remediation work with external systems.")
ssvc_app = typer.Typer(help="Inspect SSVC decisions.")

console = Console()
err_console = Console(stderr=True)


def _cli_error(exc: Exception) -> typer.Exit:
    """Render an expected domain failure as a clean message instead of a traceback.

    Exit code 2 matches Typer's own convention for rejected input, so callers can
    distinguish "you asked for something disallowed" from an unexpected crash.
    """
    err_console.print(f"[red]Error:[/red] {exc}")
    return typer.Exit(2)


app.add_typer(db_app, name="db")
app.add_typer(ingest_app, name="ingest")
app.add_typer(ingestion_app, name="ingestion")
app.add_typer(groups_app, name="groups")
app.add_typer(tasks_app, name="tasks")
app.add_typer(exceptions_app, name="exceptions")
app.add_typer(evidence_app, name="evidence")
app.add_typer(report_app, name="report")
app.add_typer(export_app, name="export")
app.add_typer(audit_app, name="audit")
app.add_typer(sync_app, name="sync")
app.add_typer(ssvc_app, name="ssvc")


def service() -> AppService:
    return build_service()


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"arh {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the installed version and exit.",
        is_eager=True,
        callback=_print_version,
    ),
) -> None:
    """Run the selected command."""
    _ = version


@app.command("init")
def init_command() -> None:
    """Create the local .arh workspace and SQLite schema."""
    db_path = service().init_workspace()
    console.print(f"Initialized AppSec Remediation Hub at {db_path}")


@db_app.command("upgrade")
def db_upgrade() -> None:
    """Apply the current schema."""
    service().init_workspace()
    console.print("Database schema is up to date")


@db_app.command("status")
def db_status() -> None:
    """Show local database status."""
    status = service().db_status()
    table = Table("Metric", "Value")
    for key, value in status.items():
        table.add_row(key, str(value))
    console.print(table)
    if status["state"] != "ready":
        raise typer.Exit(1)


@app.command("doctor")
def doctor_command(
    samples: Path | None = typer.Option(None, "--samples"),
    strict: bool = typer.Option(False, "--strict", help="Exit 1 on failed checks."),
) -> None:
    """Diagnose local runtime, database, migrations and demo inputs."""
    table = Table("Check", "Status", "Detail")
    checks = service().doctor(samples)
    for item in checks:
        table.add_row(item["check"], item["status"], item["detail"])
    console.print(table)
    if strict and any(item["status"] == "fail" for item in checks):
        raise typer.Exit(1)


@ingest_app.command("file")
def ingest_file(
    source: str = typer.Option(..., "--source", help=f"One of: {SUPPORTED_SOURCES}"),
    source_format: str = typer.Option(..., "--format", help="json, sarif or csv"),
    path: Path = typer.Option(..., "--path", exists=True, dir_okay=False),
    scope: str | None = typer.Option(None, "--scope", help="Comparable product and revision line."),
    producer_run: str | None = typer.Option(None, "--producer-run", help="Source run identifier."),
    observed_at: str | None = typer.Option(None, "--observed-at", help="ISO 8601 with time zone."),
) -> None:
    """Ingest a supported scanner or manual file."""
    try:
        run = service().ingest_file(
            source,
            source_format,
            path,
            scope=scope,
            producer_run=producer_run,
            observed_at=datetime.fromisoformat(observed_at) if observed_at is not None else None,
        )
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Ingested {run.raw_count} findings into {run.id}")
    if run.conflict:
        err_console.print("[yellow]Warning:[/yellow] Conflicting delivery held for review.")
    if run.parse_error_count:
        err_console.print(f"[yellow]Warning:[/yellow] {run.parse_error_count} input issue(s).")


@ingestion_app.command("list")
def ingestion_list() -> None:
    """List ingestion runs."""
    table = Table("Run", "Source", "Format", "Raw", "Path")
    for run in service().queries.list_ingestion_runs():
        table.add_row(run.id, run.source, run.source_format, str(run.raw_count), run.path)
    console.print(table)


@app.command("normalize")
def normalize_command(run: str = typer.Option("latest", "--run")) -> None:
    """Normalize raw findings into the canonical model."""
    try:
        result = service().normalize_findings(run)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Normalized {len(result.normalized)} findings")
    if result.references is not None:
        console.print(result.references.summary())
    if result.quarantined:
        # Never let a partial run look like a clean one.
        err_console.print(
            f"[yellow]Warning:[/yellow] {len(result.quarantined)} record(s) contain "
            f"quarantined data: {', '.join(result.quarantined)}. "
            "Their errors are recorded on the raw findings."
        )


@app.command("correlate")
def correlate_command(strategy: str = typer.Option("deterministic", "--strategy")) -> None:
    """Group normalized findings by deterministic fingerprint."""
    if strategy != "deterministic":
        raise typer.BadParameter("only deterministic strategy is available")
    hub = service()
    try:
        groups = hub.correlate_findings()
    except ValueError as exc:
        raise _cli_error(exc) from exc
    for decision in hub.queries.list_correlation_overrides():
        if decision.review_reason:
            err_console.print(f"Review {decision.id}: {decision.review_reason}")
    console.print(f"Correlated findings into {len(groups)} groups")


@app.command("score")
def score_command(profile: str = typer.Option("default", "--profile")) -> None:
    """Score finding groups."""
    if profile != "default":
        raise typer.BadParameter("only default profile is available")
    try:
        groups = service().score_groups()
    except (ValueError, OSError) as exc:
        raise _cli_error(exc) from exc
    console.print(f"Scored {len(groups)} groups")


@app.command("route")
def route_command(
    ownership: Path = typer.Option(..., "--ownership", exists=True, dir_okay=False),
) -> None:
    """Route groups to owners from ownership.yml."""
    groups = service().route_ownership(ownership)
    console.print(f"Routed {len(groups)} groups")


@app.command("enrich")
def enrich_command(source: str = typer.Option(..., "--source")) -> None:
    """Enrich groups with EPSS or CISA KEV signals."""
    try:
        signals = service().enrich(source)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Updated {len(signals)} threat intelligence records")


@groups_app.command("list")
def groups_list() -> None:
    """List finding groups."""
    table = Table("Group", "Priority", "Score", "Status", "Owner", "Title")
    for group in service().queries.list_groups():
        table.add_row(
            group.id,
            group.priority_class.value,
            str(group.score),
            group.status.value,
            group.owner,
            group.title,
        )
    console.print(table)


@groups_app.command("identity-preview")
def groups_identity_preview() -> None:
    """Compare stored package groups with current identity rules without migrating them."""
    try:
        rows = service().identity_preview()
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print_json(data=rows)


@groups_app.command("show")
def groups_show(group_id: str) -> None:
    """Show one finding group as JSON."""
    group = service().queries.get_group(group_id)
    if group is None:
        raise typer.BadParameter(f"unknown group: {group_id}")
    console.print_json(group.model_dump_json())


@groups_app.command("explain-score")
def groups_explain_score(
    group_id: str, output_format: str = typer.Option("text", "--format")
) -> None:
    """Explain a group's score."""
    group = service().queries.get_group(group_id)
    if group is None:
        raise typer.BadParameter(f"unknown group: {group_id}")
    if output_format == "json":
        console.print_json(group.score_result.model_dump_json() if group.score_result else "{}")
        return
    console.print(group.score_result.reason if group.score_result else "Group has not been scored")


@ssvc_app.command("explain")
def ssvc_explain(group_id: str, output_format: str = typer.Option("text", "--format")) -> None:
    """Explain the SSVC decision for a finding group."""
    assessment = service().explain_ssvc(group_id)
    if assessment is None:
        raise typer.BadParameter(f"unknown group: {group_id}")
    if output_format == "json":
        console.print_json(assessment.model_dump_json())
        return
    console.print(assessment.path)


@groups_app.command("merge")
def groups_merge(left: str, right: str, reason: str = typer.Option(..., "--reason")) -> None:
    """Record a manual merge decision."""
    try:
        override = service().merge_groups(left, right, reason)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Recorded merge override {override.id}")


@groups_app.command("split")
def groups_split(
    group_id: str,
    finding: str = typer.Option(..., "--finding"),
    reason: str = typer.Option(..., "--reason"),
) -> None:
    """Record a manual split decision."""
    try:
        override = service().split_group(group_id, finding, reason)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Recorded split override {override.id}")


@tasks_app.command("create")
def tasks_create() -> None:
    """Create one remediation task per routed group."""
    tasks = service().create_tasks()
    console.print(f"Created {len(tasks)} tasks")


@tasks_app.command("list")
def tasks_list(
    owner: str | None = typer.Option(None, "--owner"),
    priority: PriorityClass | None = typer.Option(None, "--priority"),
) -> None:
    """List remediation tasks."""
    table = Table("Task", "Group", "Priority", "Status", "Owner", "Title")
    for task in service().queries.list_tasks():
        if owner and task.owner != owner:
            continue
        if priority and task.priority_class != priority:
            continue
        table.add_row(
            task.id,
            task.group_id,
            task.priority_class.value,
            task.status.value,
            task.owner,
            task.title,
        )
    console.print(table)


@app.command("declarations")
def declarations() -> None:
    """Show VEX relations and review candidates as JSON."""
    console.print_json(data=service().declarations())


@tasks_app.command("show")
def tasks_show(task_id: str) -> None:
    """Show one task as JSON."""
    task = service().queries.get_task(task_id)
    if task is None:
        raise typer.BadParameter(f"unknown task: {task_id}")
    console.print_json(task.model_dump_json())


@tasks_app.command("validate")
def tasks_validate(task_id: str, actor: str = typer.Option("local-operator", "--actor")) -> None:
    """Validate task evidence."""
    try:
        task = service().validate_task(task_id, actor=actor)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Validated {task.id}")


@tasks_app.command("withdraw-validation")
def tasks_withdraw(
    task_id: str,
    reason: str = typer.Option(..., "--reason"),
    actor: str = typer.Option(..., "--actor"),
) -> None:
    """Retire the validated proof set and require a fresh attachment."""
    try:
        task = service().withdraw_validation(task_id, reason, actor)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Validation withdrawn for {task.id}")


@tasks_app.command("close")
def tasks_close(task_id: str) -> None:
    """Close a task whose remediation evidence has been validated."""
    try:
        task = service().close_task(task_id)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Closed {task.id}")


@tasks_app.command("reaped")
def tasks_reaped(since: str = typer.Option("7d", "--since")) -> None:
    """List reopened groups within the current local store."""
    _ = since
    reopened = [
        group for group in service().queries.list_groups() if group.status.value == "reopened"
    ]
    for group in reopened:
        console.print(f"{group.id} {group.title}")


@evidence_app.command("attach")
def evidence_attach(
    task: str = typer.Option(..., "--task"),
    evidence_type: str = typer.Option(..., "--type"),
    path: Path = typer.Option(..., "--path"),
    confidence: EvidenceConfidence = typer.Option(EvidenceConfidence.MEDIUM, "--confidence"),
    actor: str = typer.Option("local-operator", "--actor"),
) -> None:
    """Attach evidence to a remediation task."""
    try:
        evidence = service().attach_evidence(task, evidence_type, path, confidence, actor=actor)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Attached {evidence.id}")
    if evidence.verdict != EvidenceVerdict.PASS:
        # Silence here is what let a pointer to a missing file look like proof.
        err_console.print(
            f"[yellow]Warning:[/yellow] artifact not found at '{path}'. Recorded as "
            f"verdict={evidence.verdict.value}, confidence={evidence.confidence.value}; "
            f"it will not satisfy `arh tasks validate`."
        )


@evidence_app.command("list")
def evidence_list(task: str | None = typer.Option(None, "--task")) -> None:
    """List attached evidence, optionally filtered by task."""
    table = Table("Evidence", "Task", "Type", "Verdict", "Confidence", "Path")
    for item in service().queries.list_evidence():
        if task and item.task_id != task:
            continue
        table.add_row(
            item.id,
            item.task_id,
            item.evidence_type,
            item.verdict.value,
            item.confidence.value,
            item.path,
        )
    console.print(table)


@exceptions_app.command("request")
def exceptions_request(
    group: str = typer.Option(..., "--group"),
    decision_type: ExceptionDecisionType = typer.Option(..., "--type"),
    expires: str = typer.Option(..., "--expires"),
    reason: str = typer.Option(..., "--reason"),
    requester: str = typer.Option("developer", "--requester"),
) -> None:
    """Request a time-bound exception."""
    try:
        parsed = datetime.fromisoformat(expires)
        expires_at = parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        record = service().request_exception(group, decision_type, expires_at, reason, requester)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Requested {record.id}")


@exceptions_app.command("approve")
def exceptions_approve(
    exception_id: str,
    approver: str = typer.Option(..., "--approver"),
    control: str = typer.Option(..., "--control"),
) -> None:
    """Approve an exception."""
    try:
        record = service().approve_exception(exception_id, approver, control)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Approved {record.id}")


@exceptions_app.command("list")
def exceptions_list(expiring_days: int | None = typer.Option(None, "--expiring-days")) -> None:
    """List exceptions."""
    now = datetime.now().astimezone()
    table = Table("Exception", "Group", "Status", "Expires", "Type")
    for record in service().queries.list_exceptions():
        if (
            expiring_days is not None
            and record.expires_at is not None
            and (record.expires_at - now).days > expiring_days
        ):
            continue
        table.add_row(
            record.id,
            record.group_id,
            record.status.value,
            record.expires_at.isoformat() if record.expires_at else "",
            record.decision_type.value,
        )
    console.print(table)


@exceptions_app.command("reconcile")
def exceptions_reconcile() -> None:
    """Expire outdated exceptions and reopen impacted groups."""
    expired = service().reconcile_exceptions()
    console.print(f"Expired {len(expired)} exceptions")


@report_app.command("compare")
def report_compare(
    before: Path = typer.Option(..., "--before", exists=True),
    after: Path = typer.Option(..., "--after", exists=True),
    out: Path = typer.Option(..., "--out"),
) -> None:
    """Compare workload in two local JSON reports with a shared history."""
    try:
        path = AppService.compare_reports(before, after, out)
    except (OSError, ValueError) as exc:
        raise _cli_error(exc) from exc
    console.print(f"Wrote {path}")


@report_app.command("risk")
def report_risk(
    output_format: str = typer.Option("markdown", "--format"),
    out: Path = typer.Option(Path("reports/risk-summary.md"), "--out"),
) -> None:
    """Generate risk reports in markdown, json or csv."""
    try:
        path = service().generate_report(output_format, out)
    except ValueError as exc:
        raise _cli_error(exc) from exc
    console.print(f"Wrote {path}")


@export_app.command("findings")
def export_findings(
    output_format: str = typer.Option(..., "--format"), out: Path = typer.Option(..., "--out")
) -> None:
    """Export findings."""
    if output_format != "ocsf-json":
        raise typer.BadParameter("only ocsf-json is supported")
    path = service().export_ocsf(out)
    console.print(f"Wrote {path}")


@audit_app.command("list")
def audit_list(
    since: str | None = typer.Option(None, "--since"),
    action: str | None = typer.Option(None, "--action"),
) -> None:
    """List audit events."""
    table = Table("Event", "Subject", "Actor", "Outcome")
    for event in service().list_audit_events(since=since, action=action):
        table.add_row(event.event, event.subject_id, event.actor, event.outcome)
    console.print(table)


@sync_app.command("preview")
def sync_preview(
    repo: str = typer.Option(..., "--repo"), state: Path = typer.Option(..., "--state", exists=True)
) -> None:
    """Plan issue changes using an explicit, locally supplied observation."""
    try:
        records = service().preview_issues_from_file(repo, state)
    except (OSError, ValueError) as exc:
        raise _cli_error(exc) from exc
    console.print_json(data=records)


@sync_app.command("github-issues")
def sync_github_issues(
    repo: str = typer.Option(..., "--repo", help="GitHub repository as owner/name."),
    out: Path = typer.Option(Path("exports/github-issues.json"), "--out"),
    dry_run: bool = typer.Option(True, "--dry-run/--no-dry-run"),
    token: str | None = typer.Option(None, "--token", envvar="GITHUB_TOKEN"),
) -> None:
    """Create or preview GitHub Issues for remediation tasks."""
    path = service().sync_github_issues(repo=repo, out=out, token=token, dry_run=dry_run)
    console.print(f"Wrote {path}")


@app.command("demo")
def demo_command() -> None:
    """Run the bundled end-to-end demo and emit a Markdown risk report."""
    path = service().run_demo()
    console.print(f"Demo complete. Report: {path}")


if __name__ == "__main__":
    app()
