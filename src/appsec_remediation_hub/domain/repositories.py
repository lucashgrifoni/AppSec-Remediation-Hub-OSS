"""Repository protocols used by application services."""

from __future__ import annotations

from typing import Protocol, TypeVar

T_co = TypeVar("T_co", covariant=True)
T = TypeVar("T")


class Repository(Protocol[T]):
    def add(self, entity: T) -> T: ...
    def get(self, entity_id: str) -> T | None: ...
    def list_all(self) -> list[T]: ...


RawFindingRepository = Repository
NormalizedFindingRepository = Repository
FindingGroupRepository = Repository
AssetRepository = Repository
TaskRepository = Repository
EvidenceRepository = Repository
ExceptionRepository = Repository
IngestionRunRepository = Repository
