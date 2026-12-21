"""SQLAlchemy persistence models.

The MVP stores full domain payloads as JSON while indexing operational fields
needed by CLI workflows. This keeps schema evolution cheap while the domain
model stabilizes.
"""

from __future__ import annotations

from sqlalchemy import Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from appsec_remediation_hub.infrastructure.db.base import Base


class RawFindingModel(Base):
    __tablename__ = "raw_finding"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    raw_payload_hash: Mapped[str] = mapped_column(String(128), index=True)
    ingestion_run_id: Mapped[str] = mapped_column(String(80), index=True)
    payload: Mapped[str] = mapped_column(Text)


class NormalizedFindingModel(Base):
    __tablename__ = "normalized_finding"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    raw_finding_id: Mapped[str] = mapped_column(String(80), index=True)
    asset_ref: Mapped[str] = mapped_column(String(256), index=True)
    fingerprint: Mapped[str] = mapped_column(String(128), index=True)
    group_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    payload: Mapped[str] = mapped_column(Text)


class FindingGroupModel(Base):
    __tablename__ = "finding_group"
    __table_args__ = (Index("ix_finding_group_id_status", "id", "status"),)

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    asset_ref: Mapped[str] = mapped_column(String(256), index=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    payload: Mapped[str] = mapped_column(Text)


class AssetModel(Base):
    __tablename__ = "asset"

    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    payload: Mapped[str] = mapped_column(Text)


class RemediationTaskModel(Base):
    __tablename__ = "remediation_task"
    __table_args__ = (Index("ix_remediation_task_group_status", "group_id", "status"),)

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    group_id: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    owner: Mapped[str] = mapped_column(String(160), index=True)
    payload: Mapped[str] = mapped_column(Text)


class EvidenceModel(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(80), index=True)
    payload: Mapped[str] = mapped_column(Text)


class ExceptionRecordModel(Base):
    __tablename__ = "exception_record"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    group_id: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    payload: Mapped[str] = mapped_column(Text)


class IngestionRunModel(Base):
    __tablename__ = "ingestion_run"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    payload: Mapped[str] = mapped_column(Text)


class ThreatIntelSignalModel(Base):
    __tablename__ = "threat_intel_signal"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    cve: Mapped[str] = mapped_column(String(40), index=True)
    payload: Mapped[str] = mapped_column(Text)


class AuditEventModel(Base):
    __tablename__ = "audit_event"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    event: Mapped[str] = mapped_column(String(160), index=True)
    subject_id: Mapped[str] = mapped_column(String(160), index=True)
    payload: Mapped[str] = mapped_column(Text)


class CorrelationOverrideModel(Base):
    __tablename__ = "group_correlation_override"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    override_type: Mapped[str] = mapped_column(String(40), index=True)
    subject_id: Mapped[str] = mapped_column(String(160), index=True)
    payload: Mapped[str] = mapped_column(Text)
