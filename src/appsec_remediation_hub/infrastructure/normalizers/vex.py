"""VEX normalizer."""

from __future__ import annotations

from typing import Any

from appsec_remediation_hub.application.ids import short_hash
from appsec_remediation_hub.domain.entities import NormalizedFinding, RawFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity, Subcategory


def _value(value: Any, *keys: str) -> str | None:
    if isinstance(value, dict):
        return next(
            (v.strip() for k in keys if isinstance(v := value.get(k), str) and v.strip()), None
        )
    return value.strip() if isinstance(value, str) and value.strip() else None


def relations(raw: RawFinding) -> list[NormalizedFinding]:
    """Keep incomplete relations visible. Each ordinal is stable within its raw statement."""
    payload = raw.raw_payload
    analysis = payload.get("analysis")
    analysis = analysis if isinstance(analysis, dict) else {}
    vuln = _value(payload.get("vulnerability", payload.get("id")), "name", "@id", "id")
    status = _value(payload.get("status") or analysis.get("state"))
    products = payload.get("products", payload.get("affects", payload.get("product")))
    if not isinstance(products, list):
        products = [products]
    result: list[NormalizedFinding] = []
    for index, product in enumerate(products or [None]):
        name = _value(product, "@id", "ref", "name", "id")
        version = _value(product.get("version")) if isinstance(product, dict) else None
        info = {
            **raw.source_context,
            "source": raw.source,
            "status": status,
            "product": name,
            "version": version,
            "relation": index,
            "justification": payload.get("justification") or analysis.get("justification"),
            "detail": payload.get("impact_statement") or analysis.get("detail"),
            "timestamp": payload.get("timestamp") or raw.source_context.get("timestamp"),
            "issuer": payload.get("author") or raw.source_context.get("issuer"),
            "run": raw.ingestion_run_id,
        }
        if isinstance(product, dict) and "versions" in product:
            info["versions"] = product["versions"]
        result.append(
            NormalizedFinding(
                id=f"NF-{short_hash([raw.id, index])}",
                raw_finding_id=raw.id,
                category=Category.VEX,
                subcategory=Subcategory.NOT_APPLICABLE,
                severity=NormalizedSeverity.INFO,
                asset_ref=name or "unknown",
                cve=vuln,
                package_version=version,
                fingerprint=short_hash([name, version, vuln, status]),
                payload=info,
            )
        )
    return result
