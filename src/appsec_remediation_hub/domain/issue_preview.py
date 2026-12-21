"""Reconcile a supplied observation without assuming remote ownership or success."""

from typing import Any


def planned_action(previous: Any, desired: str) -> str:
    if previous is None:
        return "create"
    if not isinstance(previous, dict) or previous.get("uncertain") or not previous.get("number"):
        return "reconcile"
    if previous.get("closed") or previous.get("current") != previous.get("baseline"):
        return "conflict"
    if not previous.get("baseline"):
        return "reconcile"
    return "unchanged" if previous["current"] == desired else "update"
