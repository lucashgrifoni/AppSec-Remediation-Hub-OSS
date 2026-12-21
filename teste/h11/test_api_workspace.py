"""Reading a local report must never initialize or upgrade the operator's database."""

import asyncio
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

import httpx
import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.api.app import create_app


@pytest.mark.parametrize(
    "path", ["/finding-groups", "/finding-groups/FG-001", "/reports/risk-summary"]
)
@pytest.mark.parametrize("state", ["missing", "empty", "legacy", "ready"])
def test_analyst_query_preserves_workspace(tmp_path: Path, state: str, path: str) -> None:
    database = tmp_path / "workspace.db"
    settings = Settings(database_url=f"sqlite:///{database}", api_token=secrets.token_hex())
    if state == "empty":
        database.touch()
    elif state == "legacy":
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY)")
    elif state == "ready":
        AppService(settings).init_workspace()
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}

    async def read() -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_app(settings)),
            base_url="http://testserver",
            headers={"Authorization": f"Bearer {settings.api_token}"},
        ) as client:
            return (await client.get(path)).status_code

    status = asyncio.run(read())
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
    if state == "ready":
        assert status == (404 if path.endswith("FG-001") else 200)
    else:
        assert status == 503


def test_read_only_store_refuses_a_writer_and_does_not_create_a_file(tmp_path: Path) -> None:
    database = tmp_path / "no workspace.db"
    hub = AppService(Settings(database_url=f"sqlite:///{database}"), read_only=True)
    with pytest.raises(ValueError, match="read-only"):
        hub.correlate_findings()
    assert not database.exists()
