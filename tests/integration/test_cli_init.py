from __future__ import annotations

from typer.testing import CliRunner

from appsec_remediation_hub.interfaces.cli.app import app


def test_cli_init_creates_database(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    result = runner.invoke(app, ["init"])

    assert result.exit_code == 0
    assert (tmp_path / ".arh" / "appsec_hub.db").exists()
