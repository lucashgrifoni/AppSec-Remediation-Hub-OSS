"""CISA KEV client with offline-safe behavior."""

from __future__ import annotations

from datetime import date
from typing import Any

import httpx

from appsec_remediation_hub.application.records import KevRecord as KevRecord

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _parse_date(value: Any) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def fetch_kev(timeout_seconds: float = 5.0) -> dict[str, KevRecord]:
    try:
        response = httpx.get(KEV_URL, timeout=timeout_seconds)
        response.raise_for_status()
        payload: dict[str, Any] = response.json()
    except httpx.HTTPError:
        return {}
    records: dict[str, KevRecord] = {}
    for item in payload.get("vulnerabilities", []) or []:
        cve = item.get("cveID")
        if not cve:
            continue
        records[str(cve)] = KevRecord(
            ransomware=str(item.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
            due_date=_parse_date(item.get("dueDate")),
        )
    return records
