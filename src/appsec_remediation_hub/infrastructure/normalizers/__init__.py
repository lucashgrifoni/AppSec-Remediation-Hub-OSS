"""Normalizer registry."""

from __future__ import annotations

from appsec_remediation_hub.domain.entities import NormalizedFinding, RawFinding
from appsec_remediation_hub.infrastructure.normalizers import manual_csv, sast, sca, secret, vex


def normalize(raw: RawFinding) -> NormalizedFinding:
    if raw.source in {"trivy", "cyclonedx"}:
        return sca.normalize(raw)
    if raw.source in {"semgrep", "codeql"}:
        return sast.normalize(raw)
    if raw.source == "gitleaks":
        return secret.normalize(raw)
    if raw.source == "manual":
        return manual_csv.normalize(raw)
    if raw.source == "vex":
        (relation,) = vex.relations(raw)
        return relation
    raise ValueError(f"unsupported raw source: {raw.source}")
