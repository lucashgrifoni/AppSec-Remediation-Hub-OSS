"""Keep coverage export separate from the jobs that build and audit the project."""

from pathlib import Path

import yaml


def test_codecov_credential_is_confined_to_the_final_upload() -> None:
    workflow = Path(__file__).resolve().parents[1] / "ci.yml"
    source = workflow.read_text(encoding="utf-8")
    jobs = yaml.safe_load(source)["jobs"]
    uploads = [
        (name, step)
        for name, job in jobs.items()
        for step in job.get("steps", [])
        if step.get("uses", "").startswith("codecov/codecov-action@")
    ]
    assert len(uploads) == 1
    name, upload = uploads[0]
    assert name != "quality", "A Codecov export must not share the test or audit runner"
    export = jobs[name]
    assert export["needs"] == "quality"
    assert export["permissions"] == {}
    download, last_step = export["steps"]
    assert last_step == upload
    assert download["uses"].startswith("actions/download-artifact@")
    assert source.count("CODECOV_TOKEN") == 1
    assert upload["with"]["token"] == "${{ secrets.CODECOV_TOKEN }}"
    assert upload["with"]["files"] == "coverage.xml"
    assert upload["with"]["disable_search"] is True

    # Only a public push to main with explicit opt-in can transfer or export coverage.
    condition = (
        "github.event_name == 'push' && github.ref == 'refs/heads/main' && "
        "!github.event.repository.private && vars.ENABLE_CODECOV == 'true'"
    )
    assert export["if"] == condition
    artifacts = [
        step
        for step in jobs["quality"]["steps"]
        if step.get("uses", "").startswith("actions/upload-artifact@")
    ]
    assert len(artifacts) == 1
    archive = artifacts[0]
    assert archive["if"] == "matrix.os == 'ubuntu-latest' && " + condition
    assert archive["with"]["path"] == "teste/execucoes/ci/run/coverage.xml"
    assert archive["with"]["retention-days"] == 1
    assert download["with"] == {"name": archive["with"]["name"]}
