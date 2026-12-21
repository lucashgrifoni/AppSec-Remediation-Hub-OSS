"""Read the local schema and counts without initializing a workspace."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from sqlalchemy.engine import make_url

from appsec_remediation_hub.infrastructure.db.base import Base
from appsec_remediation_hub.infrastructure.db.migrations import head_revision


def inspect_workspace(url: str) -> dict[str, int | str]:
    target = make_url(url)
    head = head_revision("sqlite://")
    result: dict[str, int | str] = {
        "state": "unsupported",
        "migration_current": "none",
        "migration_head": head,
    }
    if (
        target.get_backend_name() != "sqlite"
        or not target.database
        or target.database == ":memory:"
    ):
        return result
    path = Path(target.database)
    try:
        if not path.exists():
            return {**result, "state": "missing"}
        if not path.is_file():
            return {**result, "state": "unreadable"}
        if any(Path(f"{path}{suffix}").exists() for suffix in ("-wal", "-journal")):
            return {**result, "state": "busy"}
        uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            tables = {
                row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")
            }
            if not tables:
                return {**result, "state": "empty"}
            if "alembic_version" in tables:
                revisions = db.execute("SELECT version_num FROM alembic_version").fetchall()
                if len(revisions) == 1:
                    result["migration_current"] = str(revisions[0][0])
            if result["migration_current"] != head:
                return {**result, "state": "migration_required"}
            for table in Base.metadata.tables.values():
                names = {
                    row[0]
                    for row in db.execute("SELECT name FROM pragma_table_info(?)", (table.name,))
                }
                if table.name not in tables or not set(table.columns.keys()) <= names:
                    return {**result, "state": "incompatible"}
            if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                return {**result, "state": "unreadable"}
            result["raw_findings"] = db.execute("SELECT count(*) FROM raw_finding").fetchone()[0]
            result["normalized_findings"] = db.execute(
                "SELECT count(*) FROM normalized_finding"
            ).fetchone()[0]
            result["groups"] = db.execute("SELECT count(*) FROM finding_group").fetchone()[0]
            result["tasks"] = db.execute("SELECT count(*) FROM remediation_task").fetchone()[0]
            return {**result, "state": "ready"}
    except (OSError, sqlite3.Error):
        return {**result, "state": "unreadable"}
