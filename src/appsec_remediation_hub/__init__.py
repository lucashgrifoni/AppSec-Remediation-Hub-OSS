"""AppSec Remediation Hub manages remediation work from scanner findings."""

from __future__ import annotations

from typing import TYPE_CHECKING

from appsec_remediation_hub import application

if TYPE_CHECKING:
    from appsec_remediation_hub.application.ports import Adapters

__all__ = ["__version__"]
__version__ = "1.0.0"


def _local_adapters() -> Adapters:
    """Keep driver imports lazy for domain and application-only consumers."""
    from appsec_remediation_hub.bootstrap import local_adapters

    return local_adapters()


application.default_adapters = _local_adapters
