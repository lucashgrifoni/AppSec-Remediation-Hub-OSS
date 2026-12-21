"""Smoke tests for the `arh` CLI skeleton shipped in Fase 0."""

from __future__ import annotations

from typer.testing import CliRunner

from appsec_remediation_hub import __version__
from appsec_remediation_hub.interfaces.cli.app import app

runner = CliRunner()


def test_package_version_is_non_empty_string() -> None:
    assert isinstance(__version__, str)
    assert __version__


def test_help_exits_zero_and_mentions_product_name() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "AppSec Remediation Hub" in result.output


def test_version_flag_prints_current_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_invoked_without_args_shows_help() -> None:
    result = runner.invoke(app, [])
    # Typer's no_args_is_help returns exit code 2 (usage) while printing help.
    assert result.exit_code in {0, 2}
    assert "Usage" in result.output or "Commands" in result.output


def test_doctor_reports_local_checks(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["doctor"])

    assert result.exit_code == 0
    assert "python" in result.output
    assert "database" in result.output
    assert "samples" in result.output
