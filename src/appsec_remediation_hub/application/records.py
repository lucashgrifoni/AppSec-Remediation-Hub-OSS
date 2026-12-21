"""Adapter results consumed by normalization and prioritization."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import NamedTuple


@dataclass
class ReferenceCounts:
    """Totals across the selected raw items, including already stored observations."""

    processed: int = 0
    duplicates: int = 0
    pending: int = 0
    missing_affects: int = 0

    def summary(self) -> str:
        return (
            f"CycloneDX references: processed={self.processed} duplicates={self.duplicates} "
            f"pending={self.pending} missing_affects={self.missing_affects}"
        )


class EpssScore(NamedTuple):
    """An EPSS result with the metadata needed to audit it to a specific run.

    EPSS is regenerated daily, so ``as_of`` (the score date) and ``model_version``
    pin which run produced ``score``/``percentile``. Both are optional because the
    public query API does not always return them.
    """

    score: float
    percentile: float
    as_of: date | None = None
    model_version: str | None = None


class KevRecord(NamedTuple):
    """A CISA KEV entry. Presence in the catalog means actively exploited.

    ``ransomware`` flags known ransomware-campaign use; ``due_date`` is CISA's
    remediation deadline (usable to seed an SLA). Both may be absent in the feed.
    """

    ransomware: bool = False
    due_date: date | None = None
