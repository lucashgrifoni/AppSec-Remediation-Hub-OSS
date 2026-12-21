from __future__ import annotations

import shutil
from pathlib import Path

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.infrastructure.repositories.store import Store


def test_end_to_end_demo_pipeline(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    source_root = Path(__file__).parents[2]
    shutil.copytree(source_root / "samples", tmp_path / "samples")
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / '.arh/appsec_hub.db'}"))

    report = service.run_demo()
    demo_store = Store(f"sqlite:///{tmp_path / '.arh/demo/appsec_hub.db'}")

    assert report.exists()
    assert report.stat().st_size > 100
    assert demo_store.list_groups()
    assert demo_store.list_tasks()
