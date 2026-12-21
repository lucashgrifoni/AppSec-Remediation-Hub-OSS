from __future__ import annotations

import asyncio

import httpx
from fastapi import FastAPI

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import FindingGroup
from appsec_remediation_hub.domain.enums import Category, PriorityClass
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.interfaces.api.app import create_app


class LocalClient:
    def __init__(self, app: FastAPI) -> None:
        self.transport = httpx.ASGITransport(app=app)

    def get(self, path: str, *, headers: dict[str, str] | None = None) -> httpx.Response:
        async def request() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=self.transport, base_url="http://testserver"
            ) as client:
                return await client.get(path, headers=headers)

        return asyncio.run(request())


def test_read_only_api_requires_token_and_returns_groups(tmp_path) -> None:  # type: ignore[no-untyped-def]
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'arh.db'}",
        api_token="test-token",
    )
    app = create_app(settings)
    service = AppService(settings)
    service.init_workspace()
    service.store.add_group(
        FindingGroup(
            id="FG-001",
            title="CVE in openssl",
            category=Category.SCA,
            fingerprint="fp-1",
            priority_class=PriorityClass.HIGH,
            score=75,
        )
    )

    client = LocalClient(app)

    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/finding-groups").status_code == 401
    response = client.get("/finding-groups", headers={"Authorization": "Bearer test-token"})

    assert response.status_code == 200
    assert response.json()[0]["id"] == "FG-001"


def test_read_only_api_returns_detail_and_report(tmp_path) -> None:  # type: ignore[no-untyped-def]
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'arh.db'}",
        api_token="test-token",
    )
    app = create_app(settings)
    service = AppService(settings)
    service.init_workspace()
    service.store.add_group(
        FindingGroup(
            id="FG-001",
            title="CVE in openssl",
            category=Category.SCA,
            fingerprint="fp-1",
        )
    )
    client = LocalClient(app)
    headers = {"Authorization": "Bearer test-token"}

    detail = client.get("/finding-groups/FG-001", headers=headers)
    report = client.get("/reports/risk-summary", headers=headers)

    assert detail.status_code == 200
    assert detail.json()["group"]["id"] == "FG-001"
    assert report.status_code == 200
    assert "AppSec Remediation Hub Risk Summary" in report.json()["markdown"]
    assert client.get("/finding-groups/missing", headers=headers).status_code == 404
