"""Measure synthetic batches and check that the same delivery can safely be replayed."""

import json
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings


@pytest.mark.parametrize("size", [10, 50, 150])
def test_batch_replay_and_volume(
    size: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    hub = AppService(Settings(database_url="sqlite:///sample.db"))
    data = Path("batch.csv")
    data.write_text(
        "asset_ref,category,severity,title,cve,repository\n"
        + "".join(f"app-{i},sca,high,sample,example-{i},app-{i}\n" for i in range(size)),
        encoding="utf-8",
    )
    stamp = datetime.now(UTC)
    hub.init_workspace()
    start = time.perf_counter()
    tracemalloc.start()
    try:
        first = hub.ingest_file(
            "manual", "csv", data, scope="lab", producer_run="r1", observed_at=stamp
        )
        assert len(hub.normalize_findings(first.id)) == size
        assert len(hub.correlate_findings()) == size
        assert len(hub.create_tasks()) == size
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    elapsed = time.perf_counter() - start
    before = hub.db_status()
    repeated = hub.ingest_file(
        "manual", "csv", data, scope="lab", producer_run="r1", observed_at=stamp
    )
    assert repeated.id == first.id
    assert len(hub.normalize_findings(first.id)) == 0
    assert len(hub.correlate_findings()) == size
    assert not hub.create_tasks()
    assert hub.db_status() == before
    assert (
        before["raw_findings"]
        == before["normalized_findings"]
        == before["groups"]
        == before["tasks"]
        == size
    )
    Path(f"volume-{size}.json").write_text(
        json.dumps(
            {
                "rows": size,
                "elapsed_seconds": round(elapsed, 4),
                "peak_python_bytes": peak,
                "replay": before,
            }
        ),
        encoding="utf-8",
    )
