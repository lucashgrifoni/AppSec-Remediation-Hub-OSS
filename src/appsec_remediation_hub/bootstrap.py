"""Compose one local Hub instance without sharing state between workspaces."""

from __future__ import annotations

from pathlib import Path

from appsec_remediation_hub.application.ports import Adapters, Integrations, Sources
from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.infrastructure.config import Settings as Settings
from appsec_remediation_hub.infrastructure.db.diagnostics import inspect_workspace
from appsec_remediation_hub.infrastructure.enrichment.epss import fetch_epss
from appsec_remediation_hub.infrastructure.enrichment.kev import fetch_kev
from appsec_remediation_hub.infrastructure.exporters.ocsf import export_findings
from appsec_remediation_hub.infrastructure.integrations.github_issues import create_issue
from appsec_remediation_hub.infrastructure.local_files import (
    LocalFiles,
    doctor,
    read_delivery,
    samples_directory,
)
from appsec_remediation_hub.infrastructure.normalizers import normalize
from appsec_remediation_hub.infrastructure.normalizers.cyclonedx import normalize_references
from appsec_remediation_hub.infrastructure.normalizers.vex import relations
from appsec_remediation_hub.infrastructure.parsers import supported_pairs
from appsec_remediation_hub.infrastructure.reachability.node_npm import (
    classify_package as classify_npm,
)
from appsec_remediation_hub.infrastructure.reachability.python_pip import (
    classify_package as classify_pip,
)
from appsec_remediation_hub.infrastructure.repositories.store import Store


def _classify(manifest: Path, package: str) -> tuple[str, str]:
    classifier = classify_npm if manifest.name == "package-lock.json" else classify_pip
    return classifier(manifest, package)


def _demo_settings() -> Settings:
    return Settings(
        database_url="sqlite:///./.arh/demo/appsec_hub.db",
        ssvc_tree_path=None,
        sla_policy="flat-severity",
    )


def local_adapters() -> Adapters:
    return Adapters(
        configuration=Settings,
        open_repository=Store,
        files=LocalFiles(),
        sources=Sources(
            read=read_delivery,
            normalize=normalize,
            references=normalize_references,
            declarations=relations,
            classify=_classify,
        ),
        integrations=Integrations(
            fetch_epss=fetch_epss,
            fetch_kev=fetch_kev,
            export_findings=export_findings,
            create_issue=create_issue,
        ),
        inspect_workspace=inspect_workspace,
        doctor=doctor,
        samples=samples_directory,
        demo_settings=_demo_settings,
    )


def build_service(settings: Settings | None = None, *, read_only: bool = False) -> AppService:
    return AppService(settings, read_only=read_only, adapters=local_adapters())


def source_formats() -> str:
    return ", ".join(supported_pairs())
