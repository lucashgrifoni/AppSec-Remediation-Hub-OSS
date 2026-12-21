"""SQLAlchemy-backed JSON store for MVP workflows."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, TypeVar

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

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
    ThreatIntelSignal,
)
from appsec_remediation_hub.domain.model import DomainModel
from appsec_remediation_hub.infrastructure.db.base import engine_for
from appsec_remediation_hub.infrastructure.db.migrations import run_migrations
from appsec_remediation_hub.infrastructure.db.models import (
    AssetModel,
    AuditEventModel,
    CorrelationOverrideModel,
    EvidenceModel,
    ExceptionRecordModel,
    FindingGroupModel,
    IngestionRunModel,
    NormalizedFindingModel,
    RawFindingModel,
    RemediationTaskModel,
    ThreatIntelSignalModel,
)

DomainT = TypeVar("DomainT", bound=DomainModel)


class Store:
    def __init__(self, database_url: str, *, read_only: bool = False) -> None:
        self.database_url = database_url
        self.read_only = read_only
        self.engine = engine_for(database_url, read_only=read_only)
        self.session_factory = sessionmaker(self.engine, expire_on_commit=False)
        self._schema_ready = False
        self._active: ContextVar[Session | None] = ContextVar("hub_transaction", default=None)

    @contextmanager
    def transaction(self) -> Iterator[Session]:
        """Share a write transaction across a complete application operation."""
        if self.read_only:
            raise ValueError("this workspace is read-only")
        active = self._active.get()
        if active is not None:
            yield active
            return
        self.create_schema()
        with self.session_factory.begin() as session:
            if self.engine.dialect.name == "sqlite":
                # Acquire the writer before reading an identity or checking a transition.
                session.connection().exec_driver_sql("BEGIN IMMEDIATE")
            token = self._active.set(session)
            try:
                yield session
            finally:
                self._active.reset(token)

    @contextmanager
    def _reader(self) -> Iterator[Session]:
        active = self._active.get()
        if active is not None:
            yield active
        else:
            with self.session_factory() as session:
                yield session

    @contextmanager
    def snapshot(self) -> Iterator[None]:
        """Read existing tables consistently without starting a schema migration."""
        with self.session_factory() as session:
            if self.engine.dialect.name == "sqlite":
                session.connection().exec_driver_sql("BEGIN")
            token = self._active.set(session)
            try:
                yield
            finally:
                self._active.reset(token)

    def create_schema(self) -> None:
        if not self.read_only and not self._schema_ready and self._active.get() is None:
            run_migrations(self.database_url)
            self._schema_ready = True

    def add_raw(self, entity: RawFinding) -> RawFinding:
        self._merge(
            RawFindingModel(
                id=entity.id,
                raw_payload_hash=entity.raw_payload_hash,
                ingestion_run_id=entity.ingestion_run_id,
                payload=entity.model_dump_json(),
            )
        )
        return entity

    def add_normalized(self, entity: NormalizedFinding) -> NormalizedFinding:
        self._merge(
            NormalizedFindingModel(
                id=entity.id,
                raw_finding_id=entity.raw_finding_id,
                asset_ref=entity.asset_ref,
                fingerprint=entity.fingerprint,
                group_id=entity.group_id,
                payload=entity.model_dump_json(),
            )
        )
        return entity

    def add_group(self, entity: FindingGroup) -> FindingGroup:
        self._merge(
            FindingGroupModel(
                id=entity.id,
                fingerprint=entity.fingerprint,
                asset_ref=entity.asset_ref,
                status=entity.status.value,
                payload=entity.model_dump_json(),
            )
        )
        return entity

    def add_asset(self, entity: Asset) -> Asset:
        self._merge(AssetModel(id=entity.asset_ref, payload=entity.model_dump_json()))
        return entity

    def add_task(self, entity: RemediationTask) -> RemediationTask:
        self._merge(
            RemediationTaskModel(
                id=entity.id,
                group_id=entity.group_id,
                status=entity.status.value,
                owner=entity.owner,
                payload=entity.model_dump_json(),
            )
        )
        return entity

    def add_evidence(self, entity: Evidence) -> Evidence:
        self._merge(
            EvidenceModel(id=entity.id, task_id=entity.task_id, payload=entity.model_dump_json())
        )
        return entity

    def add_exception(self, entity: ExceptionRecord) -> ExceptionRecord:
        self._merge(
            ExceptionRecordModel(
                id=entity.id,
                group_id=entity.group_id,
                status=entity.status.value,
                payload=entity.model_dump_json(),
            )
        )
        return entity

    def add_ingestion_run(self, entity: IngestionRun) -> IngestionRun:
        self._merge(IngestionRunModel(id=entity.id, payload=entity.model_dump_json()))
        return entity

    def add_threat_signal(self, entity: ThreatIntelSignal) -> ThreatIntelSignal:
        self._merge(
            ThreatIntelSignalModel(id=entity.id, cve=entity.cve, payload=entity.model_dump_json())
        )
        return entity

    def add_audit_event(self, entity: AuditEvent) -> AuditEvent:
        self._merge(
            AuditEventModel(
                id=entity.id,
                event=entity.event,
                subject_id=entity.subject_id,
                payload=entity.model_dump_json(),
            )
        )
        return entity

    def add_correlation_override(self, entity: CorrelationOverride) -> CorrelationOverride:
        subject_id = entity.group_id or entity.left_group_id or entity.id
        self._merge(
            CorrelationOverrideModel(
                id=entity.id,
                override_type=entity.override_type.value,
                subject_id=subject_id,
                payload=entity.model_dump_json(),
            )
        )
        return entity

    def list_raw(self) -> list[RawFinding]:
        return self._list(RawFindingModel, RawFinding)

    def list_normalized(self) -> list[NormalizedFinding]:
        return self._list(NormalizedFindingModel, NormalizedFinding)

    def list_groups(self, *, include_merged: bool = False) -> list[FindingGroup]:
        groups = self._list(FindingGroupModel, FindingGroup)
        if include_merged:
            return groups
        ids = {g.id for g in groups}
        return [g for g in groups if g.merged_into not in ids]

    def list_assets(self) -> list[Asset]:
        return self._list(AssetModel, Asset)

    def list_tasks(self) -> list[RemediationTask]:
        return self._list(RemediationTaskModel, RemediationTask)

    def list_evidence(self) -> list[Evidence]:
        return self._list(EvidenceModel, Evidence)

    def list_exceptions(self) -> list[ExceptionRecord]:
        return self._list(ExceptionRecordModel, ExceptionRecord)

    def list_ingestion_runs(self) -> list[IngestionRun]:
        return self._list(IngestionRunModel, IngestionRun)

    def list_threat_signals(self) -> list[ThreatIntelSignal]:
        return self._list(ThreatIntelSignalModel, ThreatIntelSignal)

    def list_audit_events(self) -> list[AuditEvent]:
        return self._list(AuditEventModel, AuditEvent)

    def list_correlation_overrides(self) -> list[CorrelationOverride]:
        return self._list(CorrelationOverrideModel, CorrelationOverride)

    def get_group(self, group_id: str) -> FindingGroup | None:
        return self._get(FindingGroupModel, FindingGroup, group_id)

    def get_task(self, task_id: str) -> RemediationTask | None:
        return self._get(RemediationTaskModel, RemediationTask, task_id)

    def get_asset(self, asset_ref: str) -> Asset | None:
        return self._get(AssetModel, Asset, asset_ref)

    def get_exception(self, exception_id: str) -> ExceptionRecord | None:
        return self._get(ExceptionRecordModel, ExceptionRecord, exception_id)

    def delete_group(self, group_id: str) -> None:
        with self.transaction() as session:
            row = session.get(FindingGroupModel, group_id)
            if row is not None:
                session.delete(row)

    def bulk_add_raw(self, entities: Iterable[RawFinding]) -> None:
        for entity in entities:
            self.add_raw(entity)

    def bulk_add_normalized(self, entities: Iterable[NormalizedFinding]) -> None:
        for entity in entities:
            self.add_normalized(entity)

    def _merge(self, model: Any) -> None:
        with self.transaction() as session:
            session.merge(model)

    def _list(self, model_cls: type[Any], domain_cls: type[DomainT]) -> list[DomainT]:
        self.create_schema()
        with self._reader() as session:
            rows = session.scalars(select(model_cls)).all()
            return [domain_cls.model_validate_json(row.payload) for row in rows]

    def _get(
        self, model_cls: type[Any], domain_cls: type[DomainT], entity_id: str
    ) -> DomainT | None:
        self.create_schema()
        with self._reader() as session:
            row = session.get(model_cls, entity_id)
            if row is None:
                return None
            return domain_cls.model_validate_json(row.payload)

    def session(self) -> Session:
        return self.session_factory()
