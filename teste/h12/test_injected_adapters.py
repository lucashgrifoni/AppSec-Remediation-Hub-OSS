"""Exercise application ports without a database, input file or remote service."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import date
from pathlib import Path
from unittest.mock import Mock, create_autospec

import pytest

from appsec_remediation_hub.application.ports import Files, Repository
from appsec_remediation_hub.application.records import EpssScore, KevRecord
from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.bootstrap import local_adapters
from appsec_remediation_hub.domain.entities import FindingGroup
from appsec_remediation_hub.domain.enums import Category, GroupStatus
from appsec_remediation_hub.infrastructure.config import Settings


def test_instances_use_independent_repository_factories(tmp_path: Path) -> None:
    options = Settings(database_url=f"sqlite:///{tmp_path / 'unused.db'}")
    first = create_autospec(Repository, instance=True, spec_set=True)
    second = create_autospec(Repository, instance=True, spec_set=True)
    writer, reader = Mock(return_value=first), Mock(return_value=second)
    defaults = local_adapters()
    current = AppService(options, adapters=replace(defaults, open_repository=writer))
    view = AppService(options, adapters=replace(defaults, open_repository=reader), read_only=True)
    writer.assert_called_once_with(options.database_url, read_only=False)
    reader.assert_called_once_with(options.database_url, read_only=True)
    assert current.queries is first
    assert view.queries is second
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("fail_audit", [False, True])
def test_read_precedes_transaction_and_audit_shares_commit(fail_audit: bool) -> None:
    events = []
    storage = create_autospec(Repository, instance=True, spec_set=True)

    @contextmanager
    def transaction():
        events.append("begin")
        try:
            yield
        except RuntimeError:
            events.append("rollback")
            raise
        else:
            events.append("commit")

    def audit(event):
        assert event.event == "ingestion.file"
        events.append("audit")
        if fail_audit:
            raise RuntimeError("audit unavailable")

    def read(source, format_name, path, run_id):
        assert (source, format_name, path) == ("manual", "csv", Path("virtual"))
        assert run_id.startswith("RUN-")
        events.append("parse")
        return "a" * 64, []

    storage.transaction.side_effect = transaction
    storage.add_ingestion_run.side_effect = lambda run: events.append("save")
    storage.add_audit_event.side_effect = audit
    defaults = local_adapters()
    hub = AppService(
        adapters=replace(
            defaults,
            open_repository=Mock(return_value=storage),
            sources=replace(defaults.sources, read=read),
        )
    )
    if fail_audit:
        with pytest.raises(RuntimeError, match="audit unavailable"):
            hub.ingest_file("manual", "csv", Path("virtual"))
    else:
        run = hub.ingest_file("manual", "csv", Path("virtual"))
        assert run.content_hash == "a" * 64
        assert storage.add_audit_event.call_args.args[0].subject_id == run.id
    assert events == ["parse", "begin", "save", "audit", "rollback" if fail_audit else "commit"]


def test_report_and_preview_use_the_injected_files(tmp_path: Path) -> None:
    output = tmp_path / "snapshot.json"
    files = create_autospec(Files, instance=True, spec_set=True)
    files.read_json.return_value = {}
    storage = create_autospec(Repository, instance=True, spec_set=True)
    storage.list_groups.return_value = [
        FindingGroup(
            id="FG-001",
            title="one",
            fingerprint="id",
            category=Category.SCA,
            status=GroupStatus.OPEN,
        )
    ]
    hub = AppService(
        adapters=replace(local_adapters(), open_repository=Mock(return_value=storage), files=files)
    )
    assert hub.generate_report("json", output) == output
    assert files.write_json.call_args.args[1]["population"]["active"] == ["FG-001"]
    assert hub.preview_issues_from_file("demo/project", output) == []
    files.read_json.assert_called_once_with(output)
    assert not output.exists()


def test_invalid_delivery_metadata_is_rejected_before_parsing() -> None:
    defaults = local_adapters()
    reader = Mock(return_value=("a" * 64, []))
    storage = create_autospec(Repository, instance=True)
    hub = AppService(
        adapters=replace(
            defaults,
            open_repository=Mock(return_value=storage),
            sources=replace(defaults.sources, read=reader),
        )
    )
    with pytest.raises(ValueError, match="scope"):
        hub.ingest_file("manual", "csv", Path("virtual"), producer_run="example")
    reader.assert_not_called()
    storage.transaction.assert_not_called()


@pytest.mark.parametrize("first", ["epss", "kev"])
def test_offline_adapters_preserve_each_others_metadata(first: str, tmp_path: Path) -> None:
    path = tmp_path / "fixture.csv"
    path.write_text(
        "asset_ref,category,severity,title,cve,repository\n"
        "app,sca,high,case,example-1,app\n"
        "lib,sca,medium,other,example-2,lib\n",
        encoding="utf-8",
    )
    defaults = local_adapters()
    settings = Settings(database_url=f"sqlite:///{tmp_path / 'local.db'}")
    epss = Mock()
    kev = Mock()
    hub = AppService(
        settings,
        adapters=replace(
            defaults, integrations=replace(defaults.integrations, fetch_epss=epss, fetch_kev=kev)
        ),
    )
    run = hub.ingest_file("manual", "csv", path)
    hub.normalize_findings(run.id)
    names = sorted(item.cve for item in hub.queries.list_normalized())
    assert len(set(names)) == 2
    sample = date(2025, 1, 5)
    epss.return_value = {key: EpssScore(0.3, 0.8, sample, "synthetic") for key in names}
    kev.return_value = {names[0]: KevRecord(True, sample)}
    hub.enrich(first)
    hub.enrich("kev" if first == "epss" else "epss")
    epss.assert_called_once_with(names)
    kev.assert_called_once_with()
    records = {item.cve: item for item in hub.queries.list_threat_signals()}
    positive, absent = (records[name] for name in names)
    assert positive.is_in_kev
    assert positive.kev_known_ransomware
    assert positive.kev_due_date == sample
    assert not absent.is_in_kev
    assert absent.kev_due_date is None
    assert all(
        item.epss_model_version == "synthetic" and item.epss_as_of == sample
        for item in records.values()
    )
    assert all(item.epss_score == 0.3 and item.epss_percentile == 0.8 for item in records.values())
    assert all(item.ssvc_inputs["kev_checked"] for item in records.values())
