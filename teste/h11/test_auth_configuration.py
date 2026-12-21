"""Data routes require a credential configured by the operator."""

import asyncio
import secrets

import httpx
import pytest

from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.api.app import create_app


def test_no_shared_credential_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARH_API_TOKEN", raising=False)
    assert Settings().api_token is None


@pytest.mark.parametrize("configured", [None, "", "   "])
def test_unconfigured_api_denies_data_and_preserves_health(configured: str | None) -> None:
    app = create_app(Settings(api_token=configured))

    async def check() -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            assert (await client.get("/health")).status_code == 200
            for path in ("/finding-groups", "/finding-groups/missing", "/reports/risk-summary"):
                response = await client.get(
                    path, headers={"Authorization": f"Bearer {secrets.token_urlsafe()}"}
                )
                assert response.status_code == 503
                assert response.headers["Cache-Control"] == "no-store"

    asyncio.run(check())
