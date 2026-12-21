"""Benchmark deterministic grouping over synthetic findings.

Run:
    python scripts/benchmark_50k.py --size 50000
"""

from __future__ import annotations

import argparse
import time

from appsec_remediation_hub.domain.correlation import fingerprint_for
from appsec_remediation_hub.domain.entities import NormalizedFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity


def build_findings(size: int) -> list[NormalizedFinding]:
    return [
        NormalizedFinding(
            id=f"NF-{index:05}",
            raw_finding_id=f"RAW-{index:05}",
            category=Category.SCA,
            severity=NormalizedSeverity.HIGH if index % 10 == 0 else NormalizedSeverity.MEDIUM,
            asset_ref=f"image:service-{index % 100}",
            package_ecosystem="pypi",
            package_name=f"package-{index % 250}",
            cve=f"CVE-2026-{index % 1000:04}",
            fingerprint=f"raw-{index}",
        )
        for index in range(size)
    ]


def run(size: int) -> dict[str, int | float]:
    findings = build_findings(size)
    started = time.perf_counter()
    groups = {fingerprint_for(finding) for finding in findings}
    elapsed = time.perf_counter() - started
    return {
        "findings": size,
        "groups": len(groups),
        "seconds": round(elapsed, 4),
        "findings_per_second": round(size / elapsed, 2) if elapsed else size,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--size", type=int, default=50_000)
    args = parser.parse_args()
    result = run(args.size)
    for key, value in result.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
