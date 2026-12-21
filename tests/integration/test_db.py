from __future__ import annotations

from sqlalchemy import inspect

from appsec_remediation_hub.domain.entities import RawFinding
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.infrastructure.db.migrations import current_revision, head_revision
from appsec_remediation_hub.infrastructure.repositories.store import Store


def test_store_persists_raw_finding_roundtrip(tmp_path) -> None:  # type: ignore[no-untyped-def]
    store = Store(f"sqlite:///{tmp_path / 'arh.db'}")
    store.create_schema()
    raw = RawFinding(
        id="RAW-1",
        source="manual",
        source_format="csv",
        category=Category.MANUAL,
        raw_payload_hash="abc",
        raw_payload={"title": "test"},
        ingestion_run_id="RUN-1",
    )

    store.add_raw(raw)

    assert store.list_raw()[0].id == "RAW-1"


def test_store_applies_versioned_migration(tmp_path) -> None:  # type: ignore[no-untyped-def]
    database_url = f"sqlite:///{tmp_path / 'arh.db'}"
    store = Store(database_url)

    store.create_schema()

    assert current_revision(database_url) == head_revision(database_url) == "0001_initial"
    assert "group_correlation_override" in inspect(store.engine).get_table_names()
