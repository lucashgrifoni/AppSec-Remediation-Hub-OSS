"""A missing observation must preserve the last recorded catalog result."""

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.bootstrap import local_adapters
from appsec_remediation_hub.domain.entities import ThreatIntelSignal
from appsec_remediation_hub.infrastructure.config import Settings


def test_unavailable_catalog_preserves_prior_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    adapters = local_adapters()
    offline = replace(adapters.integrations, fetch_kev=dict)
    hub = AppService(
        Settings(database_url="sqlite:///local.db"),
        adapters=replace(adapters, integrations=offline),
    )
    path = Path("sample.csv")
    path.write_text(
        "asset_ref,category,severity,title,cve,repository\napp,sca,high,case,example-1,app\n",
        encoding="utf-8",
    )
    run = hub.ingest_file("manual", "csv", path)
    hub.normalize_findings(run.id)
    (record,) = hub.store.list_normalized()
    signal = ThreatIntelSignal(id="ti", cve=record.cve, is_in_kev=True)
    hub.store.add_threat_signal(signal)
    with pytest.raises(ValueError, match="catalog"):
        hub.enrich("kev")
    assert hub.store.list_threat_signals() == [signal]
