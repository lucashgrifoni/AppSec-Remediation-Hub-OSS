"""SCA normalizer for Trivy and CycloneDX."""

from __future__ import annotations

from typing import Any

from packageurl import PackageURL

from appsec_remediation_hub.application.ids import short_hash
from appsec_remediation_hub.domain.entities import NormalizedFinding, RawFinding
from appsec_remediation_hub.domain.enums import Category, NormalizedSeverity, Subcategory


def normalize(raw: RawFinding) -> NormalizedFinding:
    payload = raw.raw_payload
    if raw.source == "cyclonedx":
        vulnerability = payload.get("vulnerability", {})
        component = payload.get("component", {})
        severity = _severity(_rating(vulnerability))
        package_name = _as_str(component.get("name", "unknown"))
        version = _as_str(component.get("version", "unknown"))
        ecosystem = _as_str(component.get("type", "library"))
        cve = _as_str(vulnerability.get("id", "unknown"))
        asset_ref = _as_str(payload.get("target", "sbom"))
        supplied_purl = component.get("purl")
    else:
        severity = _severity(payload.get("Severity", "unknown"))
        package_name = _as_str(payload.get("PkgName", "unknown"))
        version = _as_str(payload.get("InstalledVersion", "unknown"))
        ecosystem = (
            _as_str(payload.get("PkgIdentifier", {}).get("PURL", "pkg:generic"))
            .split("/")[0]
            .replace("pkg:", "")
        )
        cve = _as_str(payload.get("VulnerabilityID", "unknown"))
        asset_ref = _as_str(payload.get("target", "unknown"))
        supplied_purl = payload.get("PkgIdentifier", {}).get("PURL")

    purl = _as_str(supplied_purl) if supplied_purl else f"pkg:generic/{package_name}@{version}"
    identity, review = _identity(supplied_purl, version)
    details: dict[str, Any] = {"source": raw.source}
    if identity is not None:
        ecosystem = identity.type
        version = identity.version or version
        details["package_key"] = str(identity)
    else:
        details["identity_review"] = review
        details["package_key"] = [
            raw.source,
            ecosystem,
            package_name,
            version,
            supplied_purl,
            component.get("bom-ref") if raw.source == "cyclonedx" else None,
        ]
    if asset_ref in {"", "unknown", "sbom"} or cve in {"", "unknown"}:
        details["identity_review"] = "incomplete product or issue identity"
        origin = payload["component"] if raw.source == "cyclonedx" else raw.raw_payload_hash
        details["unscoped_origin"] = short_hash([raw.source, origin])
    fingerprint = short_hash([asset_ref, ecosystem, package_name, cve])
    return NormalizedFinding(
        id=f"NF-{short_hash(raw.id)}",
        raw_finding_id=raw.id,
        category=Category.SCA,
        subcategory=Subcategory.VULNERABLE_DEPENDENCY,
        severity=severity,
        asset_ref=asset_ref,
        package_name=package_name,
        package_version=version,
        package_ecosystem=ecosystem,
        purl=purl,
        cve=cve,
        cvss_score=_cvss(payload),
        fingerprint=fingerprint,
        payload=details,
    )


def _identity(value: object, version: str) -> tuple[PackageURL | None, str]:
    if not isinstance(value, str) or not value:
        return None, "missing Package URL"
    try:
        parsed = PackageURL.from_string(value)
    except ValueError:
        return None, "invalid Package URL"
    known_version = version not in {"", "unknown"}
    if parsed.version and known_version and parsed.version != version:
        return None, "conflicting package versions"
    if not parsed.version and not known_version:
        return None, "missing package version"
    return parsed._replace(version=parsed.version or version), ""


def _severity(value: Any) -> NormalizedSeverity:
    text = str(value).lower()
    return {
        "critical": NormalizedSeverity.CRITICAL,
        "high": NormalizedSeverity.HIGH,
        "medium": NormalizedSeverity.MEDIUM,
        "low": NormalizedSeverity.LOW,
        "info": NormalizedSeverity.INFO,
    }.get(text, NormalizedSeverity.UNKNOWN)


def _rating(vulnerability: dict[str, Any]) -> str:
    ratings = vulnerability.get("ratings", []) or []
    if ratings:
        return str(ratings[0].get("severity", "unknown"))
    return str(vulnerability.get("severity", "unknown"))


def _cvss(payload: dict[str, Any]) -> float | None:
    score = payload.get("CVSS", {}).get("nvd", {}).get("V3Score")
    if score is None:
        ratings = payload.get("vulnerability", {}).get("ratings", []) or []
        score = ratings[0].get("score") if ratings else None
    return float(score) if score is not None else None


def _as_str(value: Any) -> str:
    return str(value) if value is not None else "unknown"
