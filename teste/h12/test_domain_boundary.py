"""Exercise domain rules with no installed libraries and with persisted records."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

import appsec_remediation_hub
from appsec_remediation_hub.domain.entities import (
    Asset,
    FindingGroup,
    IngestionRun,
    NormalizedFinding,
    RemediationTask,
    ScoringProfile,
    ScoringSignals,
    ThreatIntelSignal,
)
from appsec_remediation_hub.domain.enums import Category, PriorityClass, TaskStatus
from appsec_remediation_hub.domain.model import DomainValidationError
from appsec_remediation_hub.domain.value_objects import (
    PURL,
    LineRange,
    RawPayloadHash,
    ScoreFactor,
    ScoreResult,
)

PACKAGE = Path(appsec_remediation_hub.__file__).resolve().parent


def test_only_stdlib_and_domain_imports() -> None:
    violations = []
    files = sorted((PACKAGE / "domain").rglob("*.py"))
    assert files
    for path in files:
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
                if node.level:
                    violations.append((path.name, node.lineno))
            elif isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            else:
                continue
            for name in modules:
                if name.split(".")[0] not in sys.stdlib_module_names and not name.startswith(
                    "appsec_remediation_hub.domain."
                ):
                    violations.append((path.name, name))
    assert not violations


def test_run_domain_and_import_use_cases_without_site_packages(tmp_path: Path) -> None:
    script = """
import importlib, pathlib, sys
sys.path.insert(0, sys.argv[1])
for path in sorted((pathlib.Path(sys.argv[1]) / 'appsec_remediation_hub/domain').glob('*.py')):
    importlib.import_module('appsec_remediation_hub.domain.' + path.stem)
from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import Asset, FindingGroup
from appsec_remediation_hub.domain.enums import Category
from appsec_remediation_hub.domain.scoring import compute_score
g = FindingGroup(id='G', title='Synthetic', category=Category.SCA, fingerprint='fp')
s = g.with_score(compute_score(g, Asset(asset_ref='test')))
assert s.score_result.factors and 0 <= s.score <= 100
assert 'pydantic' not in sys.modules
assert 'appsec_remediation_hub.infrastructure' not in sys.modules
"""
    subprocess.run(
        [sys.executable, "-I", "-B", "-S", "-c", script, str(PACKAGE.parent)],
        check=True,
        cwd=tmp_path,
    )
    assert not list(tmp_path.iterdir())


def test_assignment_and_copy_reject_invalid_state_atomically() -> None:
    group = FindingGroup(id="g", title="x", category=Category.SCA, fingerprint="a")
    with pytest.raises(DomainValidationError):
        group.score = 101
    with pytest.raises(DomainValidationError):
        group.model_copy(update={"score": -1})
    with pytest.raises(DomainValidationError):
        group.category = "other"
    with pytest.raises(DomainValidationError):
        group.unexpected = "unknown"
    assert group.score == 0
    assert group.category is Category.SCA
    assert group.model_copy() == group
    lines = LineRange(start=2, end=3)
    with pytest.raises(DomainValidationError):
        lines.start = 4
    assert (lines.start, lines.end) == (2, 3)


def test_critical_task_cannot_be_closed_by_copy() -> None:
    task = RemediationTask(
        id="t", group_id="g", owner="a", title="b", priority_class=PriorityClass.CRITICAL_NOW
    )
    with pytest.raises(DomainValidationError, match="require evidence"):
        task.model_copy(update={"status": TaskStatus.CLOSED})
    assert task.status == TaskStatus.OPEN


def test_previous_nested_record_roundtrip() -> None:
    payload = {
        "id": "g",
        "category": "sca",
        "title": "Correção",
        "fingerprint": "fp",
        "score_result": {
            "value": 25,
            "priority_class": PriorityClass.LOW.value,
            "reason": "test",
            "factors": [{"name": "severity", "value": 25.0, "weight": 100, "evidence_ref": "g"}],
        },
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T01:02:03.123456-03:00",
        "payload": {"nested": [True, None, {"category": "unchanged"}]},
    }
    group = FindingGroup.model_validate_json(json.dumps(payload))
    assert group.category is Category.SCA
    assert group.created_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert group.model_dump(include={"created_at"}) == {"created_at": group.created_at}
    assert group.model_dump()["category"] is Category.SCA
    assert isinstance(group.score_result, ScoreResult)
    assert isinstance(group.score_result.factors[0], ScoreFactor)
    assert group.score_result.priority_class is PriorityClass.LOW
    encoded = group.model_dump_json()
    assert "Correção" in encoded
    for key in ("created_at", "updated_at", "payload"):
        assert json.loads(encoded)[key] == payload[key]
    assert FindingGroup.model_validate_json(encoded) == group


@pytest.mark.parametrize(
    "change",
    [
        {"score": True},
        {"score": -1},
        {"category": "unknown-category"},
        {"reopened_count": -1},
        {"created_at": "yesterday"},
        {"fingerprint": ""},
        {"payload": []},
        {"finding_ids": [2]},
        {"score_result": {"value": 1}},
        {"score_result": []},
        {"unexpected": 1},
        {"owner": None},
        {
            "score_result": {
                "value": 25,
                "priority_class": PriorityClass.LOW.value,
                "reason": "r",
                "extra": 1,
            }
        },
    ],
)
def test_invalid_persisted_group(change: dict[str, object]) -> None:
    base = {"id": "g", "category": "sca", "title": "Test", "fingerprint": "fp"}
    with pytest.raises(DomainValidationError):
        FindingGroup.model_validate_json(json.dumps(base | change))


@pytest.mark.parametrize(
    "factory",
    [
        lambda: PURL(value="plain"),
        lambda: RawPayloadHash(value=""),
        lambda: LineRange(start=0, end=2),
        lambda: LineRange(start=3, end=1),
        lambda: ScoringProfile(epss_probability_threshold=1.001),
        lambda: ScoringSignals(epss_score=float("nan")),
        lambda: ScoringSignals(age_days=-1),
        lambda: ScoringSignals(recurrence_count=-1),
        lambda: ThreatIntelSignal(id="i", cve="id", epss_percentile=-0.01),
        lambda: Asset(asset_ref="a", criticality=6),
        lambda: ScoreFactor(name="n", weight=101, value=0, evidence_ref="a"),
        lambda: ScoreFactor(name="n", weight=1, value=-1, evidence_ref="a"),
        lambda: ScoreResult(value=101, priority_class=PriorityClass.LOW, reason="score"),
        lambda: IngestionRun(id="r", source="s", source_format="json", path="p", raw_count=-1),
        lambda: RemediationTask(id="t", group_id="g", owner="o", title="t", cycle=0),
    ],
)
def test_value_limits(factory) -> None:
    with pytest.raises(DomainValidationError):
        factory()


def test_signal_calendar_dates_and_mutable_defaults() -> None:
    signal = ThreatIntelSignal(id="i", cve="id", epss_as_of=date(2026, 1, 1), epss_score=0)
    restored = ThreatIntelSignal.model_validate_json(signal.model_dump_json())
    assert restored.epss_as_of == date(2026, 1, 1)
    assert restored.epss_score == 0.0
    restored.ssvc_inputs["source"] = "local"
    assert not signal.ssvc_inputs
    assert PURL(value="pkg:npm/test").value == "pkg:npm/test"


def test_fingerprint_and_factor_provenance_cannot_be_empty() -> None:
    with pytest.raises(DomainValidationError, match="fingerprint"):
        NormalizedFinding(id="f", raw_finding_id="r", category=Category.SCA, fingerprint="")
    with pytest.raises(DomainValidationError, match="evidence_ref"):
        ScoreFactor(name="factor", value=1, weight=1, evidence_ref="")


def test_package_cli_and_openapi_share_the_checkout_version() -> None:
    import tomllib

    from typer.testing import CliRunner

    from appsec_remediation_hub.interfaces.api.app import create_app
    from appsec_remediation_hub.interfaces.cli.app import app

    version = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"][
        "version"
    ]
    assert appsec_remediation_hub.__version__ == version
    assert create_app().openapi()["info"]["version"] == version
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"arh {version}"
