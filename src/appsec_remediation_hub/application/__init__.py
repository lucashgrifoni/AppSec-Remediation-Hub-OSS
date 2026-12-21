"""Application use cases."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    from appsec_remediation_hub.application.ports import Adapters

# Bound once by the package entry point for callers of the original constructor.
default_adapters: Callable[[], Adapters]
