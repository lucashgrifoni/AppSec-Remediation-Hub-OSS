"""Validated domain records. Only the shapes used by Hub records are supported."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields, replace
from datetime import date, datetime
from enum import StrEnum
from functools import cache
from types import UnionType
from typing import Any, Literal, Self, get_args, get_origin, get_type_hints


class DomainValidationError(ValueError):
    """A record's shape or business rules were violated."""


@dataclass(kw_only=True)
class DomainModel:
    """Keep the record operations used by the Hub and validate changes before applying them."""

    @classmethod
    @cache
    def _annotations(cls) -> dict[str, Any]:
        return get_type_hints(cls)

    def __post_init__(self) -> None:
        for name, kind in self._annotations().items():
            try:
                value = _read(kind, getattr(self, name))
            except (ValueError, TypeError, OverflowError) as exc:
                raise DomainValidationError(f"invalid {type(self).__name__}.{name}") from exc
            object.__setattr__(self, name, value)
        self._check()
        object.__setattr__(self, "_ready", True)

    def _check(self) -> None:
        """Check business rules after all fields have their native types."""

    def __setattr__(self, name: str, value: object) -> None:
        if "_ready" in vars(self):
            if name not in self._annotations():
                raise DomainValidationError(f"unknown field {name}")
            candidate = replace(self, **{name: value})
            value = getattr(candidate, name)
        object.__setattr__(self, name, value)

    def model_copy(self, *, update: dict[str, Any] | None = None) -> Self:
        return replace(self, **(update or {}))

    @classmethod
    def model_validate(cls, record: object) -> Self:
        if not isinstance(record, dict):
            raise DomainValidationError(f"expected a {cls.__name__} record")
        try:
            return cls(**record)
        except TypeError as exc:
            raise DomainValidationError(f"invalid {cls.__name__} fields") from exc

    @classmethod
    def model_validate_json(cls, payload: str) -> Self:
        return cls.model_validate(json.loads(payload))

    def model_dump(
        self, *, mode: Literal["python", "json"] = "python", include: set[str] | None = None
    ) -> dict[str, Any]:
        if mode == "python":
            data = asdict(self)
            return {k: v for k, v in data.items() if include is None or k in include}
        return {
            item.name: _json_value(getattr(self, item.name))
            for item in fields(self)
            if include is None or item.name in include
        }

    def model_dump_json(self) -> str:
        return json.dumps(
            self.model_dump(mode="json"), ensure_ascii=False, allow_nan=False, separators=(",", ":")
        )


def _read(kind: Any, value: Any) -> Any:
    """Read native fields and their JSON equivalents, including optional fields."""
    if kind is Any:
        return value
    origin = get_origin(kind)
    args = get_args(kind)
    if origin is UnionType and len(args) == 2 and args[1] is type(None):
        return None if value is None else _read(args[0], value)
    if origin is list and isinstance(value, list):
        return [_read(args[0], item) for item in value]
    if origin is tuple and isinstance(value, (list, tuple)):
        return tuple(_read(t, item) for t, item in zip(args, value, strict=True))
    if origin is dict and isinstance(value, dict):
        return {_read(args[0], key): _read(args[1], item) for key, item in value.items()}
    if type(value) is kind:
        return value
    if kind is float and type(value) is int:
        return float(value)
    if kind in (date, datetime) and isinstance(value, str):
        return kind.fromisoformat(value)
    if isinstance(kind, type):
        if issubclass(kind, StrEnum) and isinstance(value, str):
            return kind(value)
        if issubclass(kind, DomainModel):
            return kind.model_validate(value)
    raise DomainValidationError("unexpected field type")


def _json_value(value: Any) -> Any:
    if isinstance(value, DomainModel):
        return value.model_dump(mode="json")
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    return value
