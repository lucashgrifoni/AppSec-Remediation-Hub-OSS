"""The status paths must leave an empty or damaged workspace untouched."""

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.interfaces.cli.app import app


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("missing", "missing"),
        ("empty", "empty"),
        ("legacy", "migration_required"),
        ("different", "migration_required"),
        ("partial", "incompatible"),
        ("invalid", "unreadable"),
        ("current", "ready"),
    ],
)
def test_workspace_unchanged(
    condition: str, expected: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ARH_DATABASE_URL", "sqlite:///sub/hub.db")
    path = Path("sub/hub.db")
    if condition != "missing":
        path.parent.mkdir()
    if condition == "empty":
        path.touch()
    elif condition == "invalid":
        path.write_bytes(b"not sqlite data")
    elif condition in {"current", "partial", "different"}:
        AppService().init_workspace()
        if condition != "current":
            with closing(sqlite3.connect(path)) as db, db:
                if condition == "partial":
                    db.execute("ALTER TABLE finding_group RENAME TO sample")
                else:
                    db.execute("UPDATE alembic_version SET version_num='historic'")
    elif condition == "legacy":
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY)")

    def snapshot() -> dict[Path, bytes | None]:
        return {p: p.read_bytes() if p.is_file() else None for p in tmp_path.rglob("*")}

    before = snapshot()
    hub = AppService()
    assert hub.db_status()["state"] == expected
    samples = Path(__file__).parents[1] / "samples"
    dbcheck = next(row for row in hub.doctor(samples) if row["check"] == "database")
    assert dbcheck["status"] == ("pass" if expected == "ready" else "fail")
    runner = CliRunner()
    for argv in (["db", "status"], ["doctor", "--strict", "--samples", str(samples)]):
        result = runner.invoke(app, argv)
        assert result.exit_code == (0 if expected == "ready" else 1), result.output
        assert expected in result.output
    assert snapshot() == before
