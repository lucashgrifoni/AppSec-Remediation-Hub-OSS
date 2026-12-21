"""The demo is independent of the current folder and isolated from operator data."""

from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings


def test_demo_twice_outside_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    operator = AppService(Settings(database_url="sqlite:///operator.db"))
    first = operator.run_demo().read_bytes()
    assert not Path("operator.db").exists()
    demo = AppService(Settings(database_url="sqlite:///.arh/demo/appsec_hub.db"))
    assert len(demo.declarations()) == 1
    before = demo.db_status()
    assert before["groups"] == before["tasks"] == 8
    assert first == operator.run_demo().read_bytes()
    assert demo.db_status() == before
    assert all(item["status"] == "pass" for item in demo.doctor())
    assert operator.db_status()["state"] == "missing"
