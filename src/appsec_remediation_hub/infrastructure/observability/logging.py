"""structlog setup with conservative redaction."""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from typing import Any

import structlog

SECRET_KEYS = {"secret", "token", "password", "authorization", "api_key"}
REDACTED = "[REDACTED]"


def redact(_: object, __: str, event_dict: MutableMapping[str, Any]) -> Mapping[str, Any]:
    return {
        key: REDACTED if _sensitive_key(key) else _redact_nested(value)
        for key, value in event_dict.items()
    }


def _redact_nested(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            key: REDACTED if _sensitive_key(str(key)) else _redact_nested(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_nested(item) for item in value]
    return value


def _sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(marker in normalized for marker in SECRET_KEYS)


def configure_logging(json_logs: bool = False) -> None:
    renderer = structlog.processors.JSONRenderer() if json_logs else structlog.dev.ConsoleRenderer()
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            redact,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(20),
        cache_logger_on_first_use=True,
    )
