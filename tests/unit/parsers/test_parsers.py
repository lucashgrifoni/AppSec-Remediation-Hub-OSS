from __future__ import annotations

from pathlib import Path

from appsec_remediation_hub.infrastructure.normalizers import normalize
from appsec_remediation_hub.infrastructure.parsers.gitleaks import parse as parse_gitleaks
from appsec_remediation_hub.infrastructure.parsers.trivy import parse as parse_trivy


def test_trivy_parser_extracts_vulnerabilities() -> None:
    findings = parse_trivy(Path("samples/trivy.json"), "RUN-1")

    assert len(findings) >= 3
    assert all(finding.raw_payload_hash for finding in findings)


def test_gitleaks_parser_redacts_secret_value() -> None:
    findings = parse_gitleaks(Path("samples/gitleaks.json"), "RUN-1")

    assert findings
    serialized = findings[0].model_dump_json()
    assert "sample-value-for-redaction-test" not in serialized
    assert "secret_fingerprint" in serialized


def test_gitleaks_normalized_payload_stays_redacted() -> None:
    raw = parse_gitleaks(Path("samples/gitleaks.json"), "RUN-1")[0]
    normalized = normalize(raw)

    assert normalized.secret_fingerprint
    assert "sample-value-for-redaction-test" not in normalized.model_dump_json()
