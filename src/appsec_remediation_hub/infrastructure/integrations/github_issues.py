"""GitHub Issues integration."""

from __future__ import annotations

from typing import Any

import httpx


def create_issue(repo: str, token: str, payload: dict[str, Any]) -> dict[str, Any]:
    response = httpx.post(
        f"https://api.github.com/repos/{repo}/issues",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        json=payload,
        timeout=10.0,
    )
    response.raise_for_status()
    data = response.json()
    return data if isinstance(data, dict) else {"response": data}
