"""Deterministic-ish IDs for local CLI objects."""

from __future__ import annotations

import hashlib
import json
from uuid import uuid4


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:10].upper()}"


def stable_hash(payload: object) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def short_hash(payload: object) -> str:
    return stable_hash(payload)[:16]
