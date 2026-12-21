"""Application service orchestrating the CLI-first remediation workflow."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from appsec_remediation_hub import application
from appsec_remediation_hub.application.correlation import group_observations
from appsec_remediation_hub.application.identity_preview import preview_package_groups
from appsec_remediation_hub.application.ids import new_id, short_hash, stable_hash
from appsec_remediation_hub.application.ports import Adapters, Configuration, Files, Queries
from appsec_remediation_hub.application.records import ReferenceCounts
from appsec_remediation_hub.application.reports import (
    CSV_COLUMNS,
    csv_rows,
    json_report,
    markdown_report,
)
from appsec_remediation_hub.domain.declarations import project_declarations
from appsec_remediation_hub.domain.entities import (
    Asset,
    AuditEvent,
    CorrelationOverride,
    Evidence,
    ExceptionRecord,
    FindingGroup,
    IngestionRun,
    NormalizedFinding,
    RawFinding,
    RemediationTask,
    ScoringSignals,
    ThreatIntelSignal,
    utc_now,
)
from appsec_remediation_hub.domain.enums import (
    Category,
    CorrelationOverrideType,
    EvidenceConfidence,
    EvidenceVerdict,
    ExceptionDecisionType,
    ExceptionStatus,
    GroupStatus,
    TaskStatus,
)
from appsec_remediation_hub.domain.enums import NormalizedSeverity as NormalizedSeverity
from appsec_remediation_hub.domain.exceptions import (
    accept_risk,
    approve,
    require_target,
    restore_work,
)
from appsec_remediation_hub.domain.issue_preview import planned_action
from appsec_remediation_hub.domain.lifecycle import ACTIVE_STATES, Lifecycle, assign_owner
from appsec_remediation_hub.domain.periods import Coverage, RiskCut, compare_cuts
from appsec_remediation_hub.domain.regrouping import (
    check_decision,
    merge_records,
    merge_tasks,
)
from appsec_remediation_hub.domain.reporting import RiskSnapshot, effective
from appsec_remediation_hub.domain.scoring import compute_score
from appsec_remediation_hub.domain.sla import compute_due, resolve_policy
from appsec_remediation_hub.domain.ssvc import SsvcAssessment, SsvcTree, assess, tree_from_rows
from appsec_remediation_hub.domain.task_policy import baseline, synchronize


@dataclass(frozen=True)
class NormalizationResult:
    """Outcome of a normalize run, including records that could not be read.

    ``quarantined`` identifies raw items with one or more pending records or relations.
    Their valid siblings are still normalized. Reasons remain in ``parse_errors``.
    """

    normalized: list[NormalizedFinding] = field(default_factory=list)
    quarantined: list[str] = field(default_factory=list)
    references: ReferenceCounts | None = None

    def __len__(self) -> int:
        return len(self.normalized)


class AppService:
    def __init__(
        self,
        settings: Configuration | None = None,
        *,
        read_only: bool = False,
        adapters: Adapters | None = None,
    ) -> None:
        self.adapters = adapters if adapters is not None else application.default_adapters()
        self.settings = settings if settings is not None else self.adapters.configuration()
        self.store = self.adapters.open_repository(self.settings.database_url, read_only=read_only)
        self.lifecycle = Lifecycle()

    @property
    def queries(self) -> Queries:
        """Read operations used by the CLI and analyst API."""
        return self.store

    def init_workspace(self) -> Path:
        db_path = self.adapters.files.prepare_workspace(self.settings.database_url)
        self.store.create_schema()
        self._audit("workspace.init", "database", str(db_path))
        return db_path

    def db_status(self) -> dict[str, int | str]:
        return self.adapters.inspect_workspace(self.settings.database_url)

    def doctor(self, samples_dir: Path | None = None) -> list[dict[str, str]]:
        return self.adapters.doctor(self.db_status(), samples_dir)

    def ingest_file(
        self,
        source: str,
        source_format: str,
        path: Path,
        *,
        scope: str | None = None,
        producer_run: str | None = None,
        observed_at: datetime | None = None,
    ) -> IngestionRun:
        run = IngestionRun(
            id=new_id("RUN"),
            source=source.lower(),
            source_format=source_format.lower(),
            path=str(path),
            scope=scope,
            producer_run=producer_run,
            observed_at=observed_at,
        )
        digest, raw_findings = self.adapters.sources.read(source, source_format, path, run.id)
        run.content_hash = digest
        with self.store.transaction():
            if producer_run:
                for prior in self.store.list_ingestion_runs():
                    if not run.same_delivery(prior):
                        continue
                    if prior.content_hash == digest and prior.observed_at == observed_at:
                        self._audit("ingestion.replay", "ingestion_run", prior.id)
                        return prior
                    run.conflict = True
            return self._save_import(run, raw_findings)

    def _save_import(self, run: IngestionRun, raw_findings: list[RawFinding]) -> IngestionRun:
        for raw in raw_findings:
            if run.conflict:
                raw.parse_errors.append("conflicting producer delivery, review required")
            self.store.add_raw(raw)
        completed = run.model_copy(
            update={
                "completed_at": utc_now(),
                "raw_count": len(raw_findings),
                "parse_error_count": sum(len(raw.parse_errors) for raw in raw_findings),
            }
        )
        self.store.add_ingestion_run(completed)
        self._audit(
            "ingestion.file",
            "ingestion_run",
            completed.id,
            {"source": run.source, "count": len(raw_findings), "conflict": run.conflict},
            outcome="partial" if completed.parse_error_count or run.conflict else "success",
        )
        return completed

    def normalize_findings(self, run: str = "latest") -> NormalizationResult:
        """Normalize raw findings, quarantining individual records that cannot be read.

        A single malformed record used to abort the whole run, which left every finding
        behind it unprocessed while `correlate`/`score`/`report` still exited 0 and
        reported zero risk. Failures are now recorded on the raw row and reported, so a
        partial ingest is visible instead of looking like a clean empty result.
        """
        with self.store.transaction():
            result, skipped = self._normalize_batch(run)
        # Persist quarantine reasons and the audit event even when no record was usable.
        if result.quarantined and not result.normalized and not skipped:
            summary = f" {result.references.summary()}." if result.references else ""
            raise ValueError(
                f"no findings could be normalized: all {len(result.quarantined)} record(s) failed. "
                f"Inspect the source report. Errors are stored on the raw findings.{summary}"
            )
        return result

    def _normalize_batch(self, run: str) -> tuple[NormalizationResult, int]:
        raw_findings = self._raw_for_run(run)
        runs = {item.id: item for item in self.store.list_ingestion_runs()}
        existing = self.store.list_normalized()
        existing_raw_ids = {finding.raw_finding_id for finding in existing}
        existing_ids = {finding.id for finding in existing}
        normalized: list[NormalizedFinding] = []
        quarantined: list[str] = []
        references: ReferenceCounts | None = None
        skipped = 0
        for raw in raw_findings:
            delivery = runs.get(raw.ingestion_run_id)
            if delivery and delivery.conflict:
                quarantined.append(raw.id)
                continue
            if raw.source != "cyclonedx" and raw.id in existing_raw_ids:
                skipped += 1
                continue
            try:
                if raw.source == "cyclonedx":
                    references = references or ReferenceCounts()
                    findings, errors = self.adapters.sources.references(raw, references)
                elif raw.source == "vex":
                    findings, errors = self.adapters.sources.declarations(raw), []
                else:
                    findings, errors = [self.adapters.sources.normalize(raw)], []
            except Exception as exc:  # untrusted input: quarantine and keep the run going
                findings = []
                errors = [*raw.parse_errors, f"normalize failed: {type(exc).__name__}: {exc}"]
            if errors:
                quarantined.append(raw.id)
                reasons = list(dict.fromkeys(errors))
                if reasons != raw.parse_errors:
                    self.store.add_raw(raw.model_copy(update={"parse_errors": reasons}))
            for finding in findings:
                if finding.id in existing_ids:
                    skipped += 1
                    continue
                if delivery and delivery.scope:
                    finding.payload["scope"] = delivery.scope
                    if "sarif_identity" in finding.payload:
                        finding.fingerprint = short_hash([delivery.scope, finding.fingerprint])
                        if finding.asset_ref == "unknown":
                            finding.asset_ref = delivery.scope
                self.store.add_normalized(finding)
                normalized.append(finding)
        details: dict[str, Any] = {"count": len(normalized), "quarantined": len(quarantined)}
        if references is not None:
            details["references"] = asdict(references)
        self._audit(
            "findings.normalize",
            "ingestion_run",
            run,
            details,
            outcome="partial" if quarantined else "success",
        )
        return NormalizationResult(normalized, quarantined, references), skipped

    def correlate_findings(self) -> list[FindingGroup]:
        with self.store.transaction():
            return self._correlate_batch()

    def _correlate_batch(self) -> list[FindingGroup]:
        by_id = {g.id: g for g in self.store.list_groups(include_merged=True)}
        overrides = self.store.list_correlation_overrides()
        self._apply_decisions(by_id, overrides)
        batch = group_observations(
            by_id,
            overrides,
            [item for item in self.store.list_normalized() if item.category != Category.VEX],
            self.store.list_ingestion_runs(),
            self.store.list_raw(),
            self.lifecycle,
        )
        recurrences, review = batch.recurrences, batch.review
        stored_groups: list[FindingGroup] = []
        for group, related in batch.entries:
            self.store.add_group(group)
            for finding in related:
                self.store.add_normalized(finding.model_copy(update={"group_id": group.id}))
            stored_groups.append(group)
        if recurrences:
            self._create_tasks(set(recurrences))
        self._audit(
            "findings.correlate",
            "finding_group",
            "all",
            {"groups": len(stored_groups), "review": sorted(review), "recurrences": recurrences},
            outcome="partial" if review else "success",
        )
        return stored_groups

    def identity_preview(self) -> list[dict[str, Any]]:
        if self.adapters.files.missing_workspace(self.settings.database_url):
            raise ValueError("workspace is missing, initialize it before comparing identities")
        with self.store.snapshot():
            return preview_package_groups(self.store, self.adapters.sources.normalize)

    def merge_groups(
        self, left_group_id: str, right_group_id: str, reason: str, actor: str = "user"
    ) -> CorrelationOverride:
        return self._record_decision(
            CorrelationOverride(
                id=new_id("COR"),
                override_type=CorrelationOverrideType.MERGE,
                reason=reason.strip(),
                actor=actor.strip(),
                left_group_id=left_group_id,
                right_group_id=right_group_id,
            )
        )

    def split_group(
        self, group_id: str, finding_id: str, reason: str, actor: str = "user"
    ) -> CorrelationOverride:
        return self._record_decision(
            CorrelationOverride(
                id=new_id("COR"),
                override_type=CorrelationOverrideType.SPLIT,
                reason=reason.strip(),
                actor=actor.strip(),
                group_id=group_id,
                finding_id=finding_id,
            )
        )

    def _check_decision(
        self, decision: CorrelationOverride, groups: dict[str, FindingGroup]
    ) -> None:
        check_decision(
            decision,
            groups,
            self.store.list_tasks(),
            self.store.list_evidence(),
            self.store.list_exceptions(),
        )

    def _record_decision(self, decision: CorrelationOverride) -> CorrelationOverride:
        with self.store.transaction():
            self._check_decision(decision, {g.id: g for g in self.store.list_groups()})
            self.store.add_correlation_override(decision)
            details = {"override": decision.id, "reason": decision.reason}
            if decision.right_group_id:
                details["right_group_id"] = decision.right_group_id
            if decision.finding_id:
                details["finding_id"] = decision.finding_id
            self._audit(
                f"correlation.{decision.override_type.value}",
                "finding_group",
                decision.group_id or decision.left_group_id or "",
                details,
                actor=decision.actor,
            )
            return decision

    def declarations(self) -> list[dict[str, Any]]:
        return project_declarations(self.store.list_normalized())

    def _work_groups(self) -> list[FindingGroup]:
        return [group for group in self.store.list_groups() if group.category != Category.VEX]

    def score_groups(self) -> list[FindingGroup]:
        with self.store.transaction():
            return self._score_groups()

    def _score_groups(self) -> list[FindingGroup]:
        cve_signals = {signal.cve: signal for signal in self.store.list_threat_signals()}
        findings_by_group = _findings_by_group(self.store.list_normalized())
        ssvc_tree = self._load_ssvc_tree()
        at = utc_now()
        version = "hub-v2-" + short_hash(
            sorted(
                [*[point.value for point in key], decision.value]
                for key, decision in (ssvc_tree or {}).items()
            )
        )
        scored: list[FindingGroup] = []
        for group in self._work_groups():
            asset = self.store.get_asset(group.asset_ref) or Asset(asset_ref=group.asset_ref)
            signals = self._signals_for_group(
                group, asset, findings_by_group.get(group.id, []), cve_signals
            )
            ssvc = assess(group, asset, signals, ssvc_tree)
            result = compute_score(group, asset, signals, assessment=ssvc)
            trace = _priority_trace(version, at, asset, signals, ssvc)
            previous = group.payload.get("priority", {})
            if (
                trace == previous
                and result == group.score_result
                and group.ssvc_decision == ssvc.decision.value
            ):
                scored.append(group)
                continue
            scored_group = group.with_score(result).model_copy(
                update={
                    "ssvc_decision": ssvc.decision.value,
                    "payload": {**group.payload, "priority": trace},
                }
            )
            self.store.add_group(scored_group)
            self._audit(
                "priority.change",
                "finding_group",
                group.id,
                {
                    "previous_policy": previous.get("policy"),
                    "policy": version,
                    "previous_score": group.score,
                    "score": result.value,
                    "previous_decision": group.ssvc_decision,
                    "decision": ssvc.decision.value,
                    "previous_priority": group.priority_class.value,
                    "priority": result.priority_class.value,
                    "reason": result.reason,
                    "source": ssvc.source,
                    "inputs": trace,
                },
            )
            scored.append(scored_group)
        self._sync_tasks(scored, "score")
        self._audit("findings.score", "finding_group", "all", {"groups": len(scored)})
        return scored

    def _load_ssvc_tree(self) -> SsvcTree | None:
        path = self.settings.ssvc_tree_path
        if not path:
            return None
        data = self.adapters.files.read_policy(Path(path))
        rows = data.get("tree", [])
        if not isinstance(rows, list) or not rows:
            raise ValueError("custom SSVC policy requires a nonempty tree")
        try:
            tree = tree_from_rows(rows)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("invalid SSVC policy row") from exc
        if len(rows) != len(tree):
            raise ValueError("duplicate SSVC policy path")
        return tree

    def explain_ssvc(self, group_id: str) -> SsvcAssessment | None:
        group = self.store.get_group(group_id)
        if group is None:
            return None
        stored = group.payload.get("priority", {}).get("assessment")
        if stored:
            return SsvcAssessment.model_validate(stored)
        asset = self.store.get_asset(group.asset_ref) or Asset(asset_ref=group.asset_ref)
        cve_signals = {signal.cve: signal for signal in self.store.list_threat_signals()}
        findings_by_group = _findings_by_group(self.store.list_normalized())
        signals = self._signals_for_group(
            group, asset, findings_by_group.get(group.id, []), cve_signals
        )
        return assess(group, asset, signals, self._load_ssvc_tree())

    def route_ownership(self, ownership_path: Path) -> list[FindingGroup]:
        ownership = self.adapters.files.read_policy(ownership_path)
        with self.store.transaction():
            return self._route_ownership(ownership)

    def _route_ownership(self, ownership: dict[str, Any]) -> list[FindingGroup]:
        assets = (
            ownership.get("assets", {}) if isinstance(ownership.get("assets", {}), dict) else {}
        )
        fallback_owner = str(ownership.get("fallback_owner", "appsec") or "").strip()
        assignments: dict[str, str] = {}
        for asset_ref, raw_asset in assets.items():
            if isinstance(raw_asset, dict):
                owner = str(raw_asset.get("owner", fallback_owner) or "").strip()
                assignments[str(asset_ref)] = owner
                self.store.add_asset(
                    Asset(
                        asset_ref=str(asset_ref),
                        owner=owner,
                        service=str(raw_asset.get("service")) if raw_asset.get("service") else None,
                        repository=str(raw_asset.get("repository"))
                        if raw_asset.get("repository")
                        else None,
                        criticality=int(raw_asset.get("criticality", 3)),
                        internet_exposed=bool(raw_asset.get("internet_exposed", False)),
                        data_sensitivity=str(raw_asset.get("data_sensitivity", "medium")),
                        ssvc_inputs=dict(raw_asset.get("ssvc", {})),
                        dependency_manifest=str(raw_asset.get("dependency_manifest"))
                        if raw_asset.get("dependency_manifest")
                        else None,
                    )
                )

        routed: list[FindingGroup] = []
        for group in self._work_groups():
            updated = assign_owner(group, assignments.get(group.asset_ref, fallback_owner))
            if updated is not group:
                self.store.add_group(updated)
                self._audit(
                    "ownership.change",
                    "finding_group",
                    group.id,
                    {
                        "previous_owner": group.owner,
                        "owner": updated.owner,
                        "previous_status": group.status.value,
                        "status": updated.status.value,
                        "reason": "asset policy" if group.asset_ref in assignments else "fallback",
                    },
                )
            routed.append(updated)
        self._sync_tasks(routed, "routing")
        self._audit("ownership.route", "finding_group", "all", {"groups": len(routed)})
        return routed

    def _sync_tasks(self, groups: list[FindingGroup], reason: str) -> None:
        active = {group.id: group for group in groups if group.status in ACTIVE_STATES}
        tasks = [
            t
            for t in self.store.list_tasks()
            if t.group_id in active and t.status != TaskStatus.CLOSED
        ]
        if not tasks:
            return
        policy = resolve_policy(self.settings.sla_policy)
        signals = {signal.cve: signal for signal in self.store.list_threat_signals()}
        findings = _findings_by_group(self.store.list_normalized())
        for task in tasks:
            group = active[task.group_id]
            kev_due, ransomware = _kev_sla_inputs(group, findings, signals)
            deadline, basis = compute_due(
                policy,
                group.priority_class,
                task.created_at,
                group.ssvc_decision,
                kev_due,
                ransomware,
            )
            updated = synchronize(task, group, deadline, basis, utc_now())
            if updated is task:
                continue
            self.store.add_task(updated)
            self._audit(
                "tasks.sync",
                "remediation_task",
                task.id,
                {
                    "source": reason,
                    "before": baseline(task),
                    "after": baseline(updated),
                    "clock_start": task.created_at.isoformat(),
                    "basis": basis,
                    "proposed_due": deadline.isoformat(),
                    "review": updated.review_fields,
                },
            )

    def create_tasks(self) -> list[RemediationTask]:
        self.store.create_schema()
        with self.store.transaction():
            return self._create_tasks()

    def _create_tasks(self, eligible: set[str] | None = None) -> list[RemediationTask]:
        tasks = self.store.list_tasks()
        live = {t.group_id for t in tasks if t.status != TaskStatus.CLOSED}
        history = {t.group_id: t for t in sorted(tasks, key=lambda item: (item.cycle, item.id))}
        used_ids = {t.id for t in tasks}
        number = len(tasks)
        policy = resolve_policy(self.settings.sla_policy)
        cve_signals = {signal.cve: signal for signal in self.store.list_threat_signals()}
        findings_by_group = _findings_by_group(self.store.list_normalized())
        created: list[RemediationTask] = []
        for group in self.store.list_groups():
            if eligible is not None and group.id not in eligible:
                continue
            if (
                group.status not in ACTIVE_STATES
                or group.id in live
                or group.category == Category.VEX
            ):
                continue
            previous = history.get(group.id)
            observation = group.payload.get("recurrence_run")
            if previous and (
                group.status != GroupStatus.REOPENED
                or not observation
                or observation == previous.observation_run_id
            ):
                continue
            kev_due, kev_ransomware = _kev_sla_inputs(group, findings_by_group, cve_signals)
            started = utc_now()
            due_at, sla_basis = compute_due(
                policy,
                group.priority_class,
                started,
                ssvc_decision=group.ssvc_decision,
                kev_due_date=kev_due,
                kev_ransomware=kev_ransomware,
            )
            number += 1
            while f"TASK-{number:03}" in used_ids:
                number += 1
            task = RemediationTask(
                id=f"TASK-{number:03}",
                cycle=previous.cycle + 1 if previous else 1,
                previous_task_id=previous.id if previous else None,
                observation_run_id=observation,
                group_id=group.id,
                title=f"Remediate {group.title}",
                owner=group.owner,
                priority_class=group.priority_class,
                playbook_id=_playbook_for(group),
                due_at=due_at,
                sla_basis=sla_basis,
                created_at=started,
                updated_at=started,
            )
            task = task.model_copy(update={"policy_baseline": baseline(task)})
            self.store.add_task(task)
            self._audit(
                "tasks.assign",
                "remediation_task",
                task.id,
                {
                    "group": group.id,
                    "source": "group",
                    "applied": baseline(task),
                    "basis": sla_basis,
                    "clock_start": started.isoformat(),
                },
            )
            created.append(task)
            if observation:
                self._audit(
                    "tasks.recur",
                    "remediation_task",
                    task.id,
                    {
                        "group": group.id,
                        "cycle": task.cycle,
                        "previous": task.previous_task_id,
                        "observation": observation,
                        "reason": "new comparable observation",
                    },
                )
        self._audit("tasks.create", "remediation_task", "bulk", {"count": len(created)})
        return created

    def _active_cycle(self, task_id: str) -> tuple[RemediationTask, FindingGroup]:
        task = self.store.get_task(task_id)
        if task is None:
            raise ValueError(f"unknown task: {task_id}")
        if task.status == TaskStatus.CLOSED:
            raise ValueError(f"task {task_id} is already closed")
        group = self.store.get_group(task.group_id)
        if (
            group is None
            or group.merged_into
            or group.status not in ACTIVE_STATES
            or group.category == Category.VEX
        ):
            raise ValueError(f"task {task_id} has no active group")
        return task, group

    def attach_evidence(
        self,
        task_id: str,
        evidence_type: str,
        path: Path,
        confidence: EvidenceConfidence,
        *,
        actor: str = "local-operator",
    ) -> Evidence:
        self.store.create_schema()
        if not evidence_type.strip() or not actor.strip():
            raise ValueError("evidence type and actor are required")
        with self.store.transaction():
            task, group = self._active_cycle(task_id)
            if task.status == TaskStatus.VALIDATED:
                raise ValueError(
                    "task is already validated, withdraw validation before attaching evidence"
                )
            digest = self.adapters.files.digest(path)
            recorded = confidence if digest else EvidenceConfidence.LOW
            evidence = Evidence(
                id=new_id("EV"),
                task_id=task_id,
                evidence_type=evidence_type.strip(),
                path=str(self.adapters.files.absolute_path(path)),
                group_id=group.id,
                subject=group.fingerprint,
                cycle=task.cycle,
                digest=digest,
                attached_by=actor.strip(),
                verdict=EvidenceVerdict.PASS if digest else EvidenceVerdict.INCONCLUSIVE,
                confidence=recorded,
            )
            self.store.add_evidence(evidence)
            updated = task.model_copy(
                update={"evidence_confidences": [*task.evidence_confidences, recorded]}
            )
            if updated.status in {TaskStatus.OPEN, TaskStatus.REOPENED}:
                updated = self.lifecycle.transition(
                    updated, TaskStatus.IN_PROGRESS, "evidence attached", actor
                )
            self.store.add_task(updated)
            self._audit(
                "evidence.attach",
                "remediation_task",
                task_id,
                {
                    "evidence": evidence.id,
                    "verdict": evidence.verdict.value,
                    "cycle": task.cycle,
                    "group": group.id,
                    "sha256": digest,
                },
                actor=actor,
            )
            return evidence

    def _passing_evidence(self, task: RemediationTask, group: FindingGroup) -> list[str]:
        """Check binding and bytes at both decision points. Legacy proofs require reattachment."""
        return sorted(
            item.id
            for item in self.store.list_evidence()
            if item.task_id == task.id
            and item.id not in task.withdrawn_evidence_ids
            and item.cycle == task.cycle
            and item.group_id == group.id
            and item.subject == group.fingerprint
            and item.verdict == EvidenceVerdict.PASS
            and item.confidence != EvidenceConfidence.LOW
            and item.attached_by
            and item.digest
            and item.digest == self.adapters.files.digest(Path(item.path))
        )

    def validate_task(self, task_id: str, *, actor: str = "local-operator") -> RemediationTask:
        if not actor.strip():
            raise ValueError("validator is required")
        with self.store.transaction():
            task, group = self._active_cycle(task_id)
            evidence = self._passing_evidence(task, group)
            if not evidence:
                raise ValueError(
                    f"task {task_id} cannot be validated: it has no attached evidence "
                    "with matching content, target, cycle and medium or high confidence"
                )
            updated = self.lifecycle.advance_to(
                task, TaskStatus.VALIDATED, "evidence validated", actor
            ).model_copy(
                update={
                    "validated_evidence_ids": evidence,
                    "validated_at": utc_now(),
                    "validated_by": actor.strip(),
                }
            )
            self.store.add_task(updated)
            self._audit(
                "tasks.validate",
                "remediation_task",
                task_id,
                {"evidence": evidence, "cycle": task.cycle},
                actor=actor,
            )
            return updated

    def withdraw_validation(self, task_id: str, reason: str, actor: str) -> RemediationTask:
        if not reason.strip() or not actor.strip():
            raise ValueError("a reason and reviewer are required")
        with self.store.transaction():
            task, _ = self._active_cycle(task_id)
            if task.status != TaskStatus.VALIDATED:
                raise ValueError("only a validated task can return for fresh evidence")
            updated = self.lifecycle.transition(
                task, TaskStatus.IN_PROGRESS, reason, actor
            ).model_copy(
                update={
                    "withdrawn_evidence_ids": [
                        *task.withdrawn_evidence_ids,
                        *task.validated_evidence_ids,
                    ],
                    "validated_evidence_ids": [],
                    "validated_by": None,
                    "validated_at": None,
                }
            )
            self.store.add_task(updated)
            self._audit(
                "tasks.withdraw",
                "remediation_task",
                task.id,
                {
                    "reason": reason,
                    "cycle": task.cycle,
                    "evidence": task.validated_evidence_ids,
                },
                actor=actor,
            )
            return updated

    def close_task(self, task_id: str) -> RemediationTask:
        with self.store.transaction():
            task, group = self._active_cycle(task_id)
            if task.status != TaskStatus.VALIDATED:
                raise ValueError(
                    f"task {task_id} is {task.status.value} and cannot be closed: closure "
                    f"requires validated evidence. Attach evidence and run "
                    f"`arh tasks validate {task_id}` first"
                )
            if (
                not task.validated_by
                or not task.validated_at
                or not task.validated_evidence_ids
                or self._passing_evidence(task, group) != task.validated_evidence_ids
            ):
                raise ValueError(
                    f"task {task_id} requires unchanged validated evidence for this cycle"
                )
            closed = self.lifecycle.transition(
                task, TaskStatus.CLOSED, "remediation validated", "system"
            )
            self.store.add_task(closed)
            resolved = self.lifecycle.advance_to(
                group, GroupStatus.RESOLVED, "remediation validated", "system"
            )
            closed_group = self.lifecycle.transition(
                resolved, GroupStatus.CLOSED, "remediation closed", "system"
            )
            closed_group.payload["closed_at"] = closed_group.updated_at.isoformat()
            self.store.add_group(closed_group)
            self._audit(
                "tasks.close",
                "remediation_task",
                task_id,
                {"evidence": task.validated_evidence_ids, "cycle": task.cycle},
            )
            return closed

    def request_exception(
        self,
        group_id: str,
        decision_type: ExceptionDecisionType,
        expires_at: datetime,
        reason: str,
        requester: str,
    ) -> ExceptionRecord:
        with self.store.transaction():
            group = self.store.get_group(group_id)
            record = ExceptionRecord(
                id=new_id("EX"),
                group_id=group_id,
                decision_type=decision_type,
                requested_by=requester.strip(),
                reason=reason.strip(),
                expires_at=expires_at,
                subject=group.fingerprint if group else None,
                recurrences=group.reopened_count if group else None,
            )
            require_target(group, record, utc_now())
            self.store.add_exception(record)
            self._audit(
                "exception.request",
                "finding_group",
                group_id,
                {"exception": record.id},
                actor=record.requested_by,
            )
            return record

    def approve_exception(self, exception_id: str, approver: str, control: str) -> ExceptionRecord:
        with self.store.transaction():
            record = self.store.get_exception(exception_id)
            if record is None:
                raise ValueError(f"unknown exception: {exception_id}")
            now = utc_now()
            group = require_target(self.store.get_group(record.group_id), record, now)
            decision = approve(record, group, approver, control, now)
            self.store.add_exception(decision)
            if decision.decision_type == ExceptionDecisionType.RISK_ACCEPTED:
                self.store.add_group(accept_risk(group, decision, now))
            self._audit(
                "exception.approve",
                "exception_record",
                exception_id,
                {"group": group.id, "expires": str(record.expires_at)},
                actor=approver.strip(),
            )
            return decision

    def reconcile_exceptions(self) -> list[ExceptionRecord]:
        with self.store.transaction():
            now = utc_now()
            records = self.store.list_exceptions()
            active = {
                item.group_id
                for item in records
                if item.decision_type == ExceptionDecisionType.RISK_ACCEPTED
                and effective(item, now)
            }
            expired: list[ExceptionRecord] = []
            holds: dict[str, set[str]] = {}
            for record in records:
                if record.status != ExceptionStatus.APPROVED or not record.expires_at:
                    continue
                if record.expires_at.utcoffset() is None:
                    raise ValueError(f"exception {record.id} requires an explicit time zone")
                if record.expires_at > now:
                    continue
                updated = record.model_copy(
                    update={"status": ExceptionStatus.EXPIRED, "updated_at": now}
                )
                self.store.add_exception(updated)
                if record.decision_type == ExceptionDecisionType.RISK_ACCEPTED:
                    holds.setdefault(record.group_id, set()).add(record.id)
                expired.append(updated)
            returned: set[str] = set()
            for group_id in sorted(holds.keys() - active):
                group = self.store.get_group(group_id)
                if group is not None:
                    restored = restore_work(group, holds[group_id], now)
                    if restored is not group:
                        self.store.add_group(restored)
                        returned.add(group_id)
            if returned:
                self._sync_tasks([g for g in self._work_groups() if g.id in returned], "expiry")
                self._create_tasks(returned)
            if expired:
                self._audit(
                    "exception.reconcile",
                    "exception_record",
                    "all",
                    {
                        "expired": len(expired),
                        "ids": sorted(item.id for item in expired),
                        "returned": sorted(returned),
                    },
                )
            return expired

    def enrich(self, source: str) -> list[ThreatIntelSignal]:
        findings = self.store.list_normalized()
        cves = sorted(
            {
                finding.cve
                for finding in findings
                if finding.cve and finding.category != Category.VEX
            }
        )
        existing = {signal.cve: signal for signal in self.store.list_threat_signals()}
        created: list[ThreatIntelSignal] = []
        if source == "epss":
            epss = self.adapters.integrations.fetch_epss(cves)
            for cve, record in epss.items():
                signal = (
                    existing.get(cve) or ThreatIntelSignal(id=f"TI-{short_hash(cve)}", cve=cve)
                ).model_copy(
                    update={
                        "epss_score": record.score,
                        "epss_percentile": record.percentile,
                        "epss_as_of": record.as_of,
                        "epss_model_version": record.model_version,
                        "cached_at": utc_now(),
                    }
                )
                self.store.add_threat_signal(signal)
                created.append(signal)
        elif source == "kev":
            kev = self.adapters.integrations.fetch_kev()
            if not kev:
                self._audit(
                    "threat.enrich",
                    "threat_intel_signal",
                    source,
                    {"reason": "empty or unavailable catalog"},
                    outcome="partial",
                )
                raise ValueError("KEV catalog unavailable or empty, previous data preserved")
            for cve in cves:
                kev_record = kev.get(cve)
                signal = (
                    existing.get(cve) or ThreatIntelSignal(id=f"TI-{short_hash(cve)}", cve=cve)
                ).model_copy(
                    update={
                        "is_in_kev": kev_record is not None,
                        "ssvc_inputs": {
                            **(existing[cve].ssvc_inputs if cve in existing else {}),
                            "kev_checked": True,
                        },
                        "kev_known_ransomware": kev_record.ransomware if kev_record else False,
                        "kev_due_date": kev_record.due_date if kev_record else None,
                        "cached_at": utc_now(),
                    }
                )
                self.store.add_threat_signal(signal)
                created.append(signal)
        else:
            raise ValueError("source must be epss or kev")
        self._audit("threat.enrich", "threat_intel_signal", source, {"count": len(created)})
        return created

    def generate_report(self, report_format: str, out: Path) -> Path:
        report_format = report_format.strip().lower()
        if report_format not in {"json", "csv", "markdown"}:
            raise ValueError("report format must be markdown, json or csv")
        snapshot = self._risk_snapshot()
        files = self.adapters.files
        if report_format == "json":
            files.write_json(out, json_report(snapshot))
        elif report_format == "csv":
            files.write_csv(out, CSV_COLUMNS, csv_rows(snapshot))
        else:
            files.save_text(out, markdown_report(snapshot))
        self._audit("report.generate", "report", str(out), {"format": report_format})
        return out

    def _risk_snapshot(self) -> RiskSnapshot:
        self.store.create_schema()
        with self.store.snapshot():
            groups = self.store.list_groups()
            tasks = self.store.list_tasks()
            exceptions = self.store.list_exceptions()
            findings = self.store.list_normalized()
            changed = [g.updated_at for g in groups]
            changed.extend(t.updated_at for t in tasks)
            changed.extend(e.updated_at for e in exceptions)
            coverage = Coverage.capture(
                self.store.list_ingestion_runs(), self.store.list_raw(), findings, changed
            )
            return RiskSnapshot.capture(
                groups,
                tasks,
                exceptions,
                utc_now(),
                findings,
                coverage,
            )

    @staticmethod
    def compare_reports(
        before: Path, after: Path, out: Path, *, files: Files | None = None
    ) -> Path:
        if files is None:
            files = application.default_adapters().files
        if files.same_path(out, before) or files.same_path(out, after):
            raise ValueError("choose an output separate from both report inputs")
        try:
            result = compare_cuts(
                RiskCut.from_report(files.read_json(before)),
                RiskCut.from_report(files.read_json(after)),
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError("two valid Hub JSON reports with coverage are required") from exc
        files.write_json(out, result)
        return out

    def render_risk_report(self) -> str:
        return markdown_report(self._risk_snapshot())

    def export_ocsf(self, out: Path) -> Path:
        payload = self.adapters.integrations.export_findings(
            self._work_groups(),
            [item for item in self.store.list_normalized() if item.category != Category.VEX],
        )
        self.adapters.files.write_json(out, payload)
        self._audit("export.ocsf", "export", str(out), {"count": len(payload)})
        return out

    def github_issue_payloads(self) -> list[dict[str, Any]]:
        return [payload for _, payload in self._issue_candidates()]

    def preview_issues_from_file(self, repo: str, path: Path) -> list[dict[str, Any]]:
        return self.preview_issues(repo, self.adapters.files.read_json(path))

    def preview_issues(self, repo: str, state: dict[str, Any]) -> list[dict[str, Any]]:
        plan = []
        with self.store.snapshot():
            for identity, payload in self._issue_candidates():
                key = stable_hash([repo.strip().casefold(), identity])
                digest = stable_hash(payload)
                action = planned_action(state.get(key), digest)
                if key in state and state[key] is None:
                    action = "reconcile"
                plan.append({"key": key, "digest": digest, "action": action, "payload": payload})
        return sorted(plan, key=lambda entry: str(entry["key"]))

    def _issue_candidates(self) -> list[tuple[str, dict[str, Any]]]:
        groups_by_id = {group.id: group for group in self.store.list_groups()}
        payloads: list[tuple[str, dict[str, Any]]] = []
        for task in self.store.list_tasks():
            group = groups_by_id.get(task.group_id)
            if (
                group is None
                or group.category == Category.VEX
                or task.status == TaskStatus.CLOSED
                or group.status not in ACTIVE_STATES
            ):
                continue
            priority = task.priority_class.value
            labels = ["appsec-remediation", f"priority:{priority}", f"owner:{task.owner}"]
            body_lines = [
                f"Finding group: `{task.group_id}`",
                f"Priority: `{priority}`",
                f"Owner: `{task.owner}`",
                f"Playbook: `{task.playbook_id}`",
            ]
            if task.due_at is not None:
                body_lines.append(f"Due: `{task.due_at.date().isoformat()}`")
            if group is not None:
                body_lines.extend(
                    [
                        "",
                        "## Risk Context",
                        f"- Score: `{group.score}`",
                        f"- Severity: `{group.severity.value}`",
                        f"- Asset: `{group.asset_ref}`",
                        f"- Title: {group.title}",
                    ]
                )
            identity = stable_hash([group.fingerprint, task.cycle])
            payloads.append(
                (
                    identity,
                    {
                        "title": f"[{priority}] {task.title}",
                        "body": "\n".join(body_lines) + "\n",
                        "labels": labels,
                    },
                )
            )
        return payloads

    def sync_github_issues(
        self,
        repo: str,
        out: Path,
        token: str | None = None,
        dry_run: bool = True,
    ) -> Path:
        payloads = self.github_issue_payloads()
        results: list[dict[str, Any]] = []
        if not dry_run:
            if not token:
                raise ValueError("GitHub token is required unless --dry-run is used")
            for payload in payloads:
                response = self.adapters.integrations.create_issue(repo, token, payload)
                results.append(
                    {
                        "title": payload["title"],
                        "url": response.get("html_url"),
                        "number": response.get("number"),
                    }
                )
        self.adapters.files.write_json(
            out, {"repo": repo, "dry_run": dry_run, "issues": payloads if dry_run else results}
        )
        self._audit("sync.github_issues", "github_repository", repo, {"count": len(payloads)})
        return out

    def list_audit_events(
        self, since: str | None = None, action: str | None = None
    ) -> list[AuditEvent]:
        self.store.create_schema()
        events = self.store.list_audit_events()
        if action:
            events = [event for event in events if event.event == action]
        if since:
            cutoff = _parse_since(since)
            events = [event for event in events if event.created_at >= cutoff]
        return sorted(events, key=lambda item: item.created_at)

    def run_demo(self) -> Path:
        demo = AppService(self.adapters.demo_settings(), adapters=self.adapters)
        samples = self.adapters.samples()
        for source, source_format, name in [
            ("trivy", "json", "trivy.json"),
            ("semgrep", "sarif", "semgrep.sarif"),
            ("gitleaks", "json", "gitleaks.json"),
            ("manual", "csv", "findings.csv"),
            ("cyclonedx", "json", "cyclonedx.json"),
            ("vex", "json", "vex.json"),
        ]:
            demo.ingest_file(
                source,
                source_format,
                samples / name,
                scope="sample/repo",
                producer_run=f"demo-v1/{name}",
            )
        demo.normalize_findings("all")
        demo.correlate_findings()
        demo.route_ownership(samples / "ownership.example.yml")
        demo.score_groups()
        demo.create_tasks()
        return demo.generate_report("markdown", Path("reports/risk-summary.md"))

    def _signals_for_group(
        self,
        group: FindingGroup,
        asset: Asset,
        findings: list[NormalizedFinding],
        cve_signals: dict[str, ThreatIntelSignal],
    ) -> ScoringSignals:
        cve = next((finding.cve for finding in findings if finding.cve), None)
        signal = cve_signals.get(cve or "")
        dependency_scope = "unknown"
        package_role = "unknown"
        package_name = next(
            (finding.package_name for finding in findings if finding.package_name), None
        )
        if asset.dependency_manifest and package_name:
            manifest = Path(asset.dependency_manifest)
            dependency_scope, package_role = self.adapters.sources.classify(manifest, package_name)
        return ScoringSignals(
            public_evidence_ref=asset.ssvc_inputs.get("public_evidence_ref"),
            kev_observed=bool(
                signal
                and (
                    signal.is_in_kev or signal.kev_added_at or signal.ssvc_inputs.get("kev_checked")
                )
            ),
            epss_score=signal.epss_score if signal else None,
            epss_percentile=signal.epss_percentile if signal else None,
            epss_as_of=signal.epss_as_of if signal else None,
            epss_model_version=signal.epss_model_version if signal else None,
            is_in_kev=signal.is_in_kev if signal else False,
            kev_known_ransomware=signal.kev_known_ransomware if signal else False,
            ssvc_decision=str(asset.ssvc_inputs.get("decision"))
            if asset.ssvc_inputs.get("decision")
            else None,
            dependency_scope=dependency_scope,
            package_role=package_role,
            recurrence_count=group.reopened_count,
        )

    def _raw_for_run(self, run: str) -> list[RawFinding]:
        raw_findings = self.store.list_raw()
        if run == "all":
            return raw_findings
        runs = sorted(self.store.list_ingestion_runs(), key=lambda item: item.started_at)
        if not runs:
            return []
        run_id = runs[-1].id if run == "latest" else run
        return [finding for finding in raw_findings if finding.ingestion_run_id == run_id]

    def _apply_decisions(
        self, groups: dict[str, FindingGroup], overrides: list[CorrelationOverride]
    ) -> None:
        for decision in sorted(overrides, key=lambda d: (d.created_at, d.id)):
            if decision.applied or decision.review_reason:
                continue
            if decision.finding_id and any(
                g.fingerprint.endswith(f":split:{decision.finding_id}")
                and decision.finding_id in g.finding_ids
                for g in groups.values()
            ):
                decision.applied = True
                self.store.add_correlation_override(decision)
                continue
            try:
                self._check_decision(decision, groups)
            except ValueError as exc:
                decision.review_reason = str(exc)
                self.store.add_correlation_override(decision)
                self._audit(
                    "correlation.review",
                    "correlation_override",
                    decision.id,
                    {"reason": str(exc)},
                    outcome="partial",
                )
                continue
            changed_tasks: list[str] = []
            if decision.left_group_id and decision.right_group_id:
                left, right = groups[decision.left_group_id], groups[decision.right_group_id]
                now = utc_now()
                groups[left.id], groups[right.id] = merge_records(left, right, now)
                self.store.add_group(groups[right.id])
                for task in merge_tasks(left.id, right.id, self.store.list_tasks(), now):
                    self.store.add_task(task)
                    changed_tasks.append(task.id)
            elif decision.group_id and decision.finding_id:
                groups[decision.group_id].finding_ids.remove(decision.finding_id)
            decision.applied = True
            self.store.add_correlation_override(decision)
            self._audit(
                "correlation.apply", "correlation_override", decision.id, {"tasks": changed_tasks}
            )

    def _audit(
        self,
        event: str,
        subject_type: str,
        subject_id: str,
        details: dict[str, Any] | None = None,
        actor: str = "system",
        outcome: str = "success",
    ) -> None:
        self.store.add_audit_event(
            AuditEvent(
                id=new_id("AUD"),
                event=event,
                subject_type=subject_type,
                subject_id=subject_id,
                actor=actor,
                outcome=outcome,
                details=details or {},
            )
        )


def _priority_trace(
    version: str, at: datetime, asset: Asset, signals: ScoringSignals, decision: SsvcAssessment
) -> dict[str, Any]:
    missing = [
        key
        for key in ("epss_score", "epss_percentile", "epss_as_of")
        if getattr(signals, key) is None
    ]
    if not signals.kev_observed:
        missing.append("kev")
    return {
        "policy": version,
        "as_of": at.date().isoformat(),
        "assessment": decision.model_dump(mode="json"),
        "signals": signals.model_dump(mode="json"),
        "missing": missing,
        "asset": asset.model_dump(
            mode="json",
            include={"asset_ref", "criticality", "internet_exposed", "data_sensitivity"},
        ),
        "epss_age_days": (at.date() - signals.epss_as_of).days if signals.epss_as_of else None,
    }


def _findings_by_group(findings: list[NormalizedFinding]) -> dict[str, list[NormalizedFinding]]:
    grouped: dict[str, list[NormalizedFinding]] = {}
    for finding in findings:
        if finding.group_id:
            grouped.setdefault(finding.group_id, []).append(finding)
    return grouped


def _parse_since(value: str, now: datetime | None = None) -> datetime:
    reference = now or utc_now()
    if len(value) >= 2 and value[:-1].isdigit() and value[-1].lower() in {"d", "h", "m"}:
        amount = int(value[:-1])
        unit = value[-1].lower()
        if unit == "d":
            return reference - timedelta(days=amount)
        if unit == "h":
            return reference - timedelta(hours=amount)
        return reference - timedelta(minutes=amount)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("since must be relative like 7d, 12h, 30m or an ISO timestamp") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _playbook_for(group: FindingGroup) -> str:
    if group.category == Category.SCA:
        return "vulnerable_dependency"
    if group.category == Category.SECRET:
        return "secret_exposed"
    if group.category == Category.IAC:
        return "iac_misconfiguration"
    if group.category == Category.CONTAINER:
        return "container_vulnerability"
    return "sast_code_weakness" if group.category == Category.SAST else "generic"


def _kev_sla_inputs(
    group: FindingGroup,
    findings_by_group: dict[str, list[NormalizedFinding]],
    cve_signals: dict[str, ThreatIntelSignal],
) -> tuple[date | None, bool]:
    for finding in findings_by_group.get(group.id, []):
        if not finding.cve:
            continue
        signal = cve_signals.get(finding.cve)
        if signal is not None:
            return signal.kev_due_date, signal.kev_known_ransomware
    return None, False
