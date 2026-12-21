"""FIRST EPSS client with offline-safe behavior."""

from __future__ import annotations

from datetime import date
from typing import Any

import httpx

from appsec_remediation_hub.application.records import EpssScore as EpssScore

EPSS_API_URL = "https://api.first.org/data/v1/epss"


def _parse_date(value: Any) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def fetch_epss(cves: list[str], timeout_seconds: float = 5.0) -> dict[str, EpssScore]:
    if not cves:
        return {}
    try:
        response = httpx.get(
            EPSS_API_URL,
            params={"cve": ",".join(sorted(set(cves)))},
            timeout=timeout_seconds,
        )
        response.raise_for_status()
        payload: dict[str, Any] = response.json()
    except httpx.HTTPError:
        return {}
    raw_version = payload.get("model_version") or payload.get("version")
    model_version = str(raw_version) if raw_version else None
    results: dict[str, EpssScore] = {}
    for row in payload.get("data", []) or []:
        cve = str(row.get("cve", ""))
        if not cve:
            continue
        results[cve] = EpssScore(
            score=float(row.get("epss", 0.0)),
            percentile=float(row.get("percentile", 0.0)),
            as_of=_parse_date(row.get("date")),
            model_version=model_version,
        )
    return results
