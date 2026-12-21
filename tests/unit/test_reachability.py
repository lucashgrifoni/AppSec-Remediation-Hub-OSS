from __future__ import annotations

from appsec_remediation_hub.infrastructure.reachability.python_pip import classify_package


def test_requirements_direct_runtime_dependency(tmp_path) -> None:  # type: ignore[no-untyped-def]
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("jinja2==3.1.4\n", encoding="utf-8")

    assert classify_package(manifest, "jinja2") == ("direct", "runtime")
