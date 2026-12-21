"""Initial JSON-backed operational schema."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "raw_finding",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("raw_payload_hash", sa.String(length=128), nullable=False),
        sa.Column("ingestion_run_id", sa.String(length=80), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index("ix_raw_finding_raw_payload_hash", "raw_finding", ["raw_payload_hash"])
    op.create_index("ix_raw_finding_ingestion_run_id", "raw_finding", ["ingestion_run_id"])
    op.create_table(
        "normalized_finding",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("raw_finding_id", sa.String(length=80), nullable=False),
        sa.Column("asset_ref", sa.String(length=256), nullable=False),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("group_id", sa.String(length=80), nullable=True),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index(
        "ix_normalized_finding_raw_finding_id", "normalized_finding", ["raw_finding_id"]
    )
    op.create_index("ix_normalized_finding_asset_ref", "normalized_finding", ["asset_ref"])
    op.create_index("ix_normalized_finding_fingerprint", "normalized_finding", ["fingerprint"])
    op.create_index("ix_normalized_finding_group_id", "normalized_finding", ["group_id"])
    op.create_table(
        "finding_group",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("fingerprint", sa.String(length=128), nullable=False, unique=True),
        sa.Column("asset_ref", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=40), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index("ix_finding_group_fingerprint", "finding_group", ["fingerprint"])
    op.create_index("ix_finding_group_asset_ref", "finding_group", ["asset_ref"])
    op.create_index("ix_finding_group_status", "finding_group", ["status"])
    op.create_index("ix_finding_group_id_status", "finding_group", ["id", "status"])
    op.create_table(
        "asset",
        sa.Column("id", sa.String(length=256), primary_key=True),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_table(
        "remediation_task",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("group_id", sa.String(length=80), nullable=False),
        sa.Column("status", sa.String(length=40), nullable=False),
        sa.Column("owner", sa.String(length=160), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index("ix_remediation_task_group_id", "remediation_task", ["group_id"])
    op.create_index("ix_remediation_task_status", "remediation_task", ["status"])
    op.create_index("ix_remediation_task_owner", "remediation_task", ["owner"])
    op.create_index("ix_remediation_task_group_status", "remediation_task", ["group_id", "status"])
    op.create_table(
        "evidence",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("task_id", sa.String(length=80), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index("ix_evidence_task_id", "evidence", ["task_id"])
    op.create_table(
        "exception_record",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("group_id", sa.String(length=80), nullable=False),
        sa.Column("status", sa.String(length=40), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index("ix_exception_record_group_id", "exception_record", ["group_id"])
    op.create_index("ix_exception_record_status", "exception_record", ["status"])
    op.create_table(
        "ingestion_run",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_table(
        "threat_intel_signal",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("cve", sa.String(length=40), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index("ix_threat_intel_signal_cve", "threat_intel_signal", ["cve"])
    op.create_table(
        "audit_event",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("event", sa.String(length=160), nullable=False),
        sa.Column("subject_id", sa.String(length=160), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index("ix_audit_event_event", "audit_event", ["event"])
    op.create_index("ix_audit_event_subject_id", "audit_event", ["subject_id"])
    op.create_table(
        "group_correlation_override",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("override_type", sa.String(length=40), nullable=False),
        sa.Column("subject_id", sa.String(length=160), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
    )
    op.create_index(
        "ix_group_correlation_override_override_type",
        "group_correlation_override",
        ["override_type"],
    )
    op.create_index(
        "ix_group_correlation_override_subject_id",
        "group_correlation_override",
        ["subject_id"],
    )


def downgrade() -> None:
    for table in [
        "audit_event",
        "group_correlation_override",
        "threat_intel_signal",
        "ingestion_run",
        "exception_record",
        "evidence",
        "remediation_task",
        "asset",
        "finding_group",
        "normalized_finding",
        "raw_finding",
    ]:
        op.drop_table(table)
