"""Read-only FastAPI interface for analyst integrations."""

from __future__ import annotations

import secrets
import time
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from appsec_remediation_hub import __version__
from appsec_remediation_hub.bootstrap import Settings, build_service

RATE_LIMIT_WINDOW_SECONDS = 60.0
RATE_LIMIT_REQUESTS = 120
RateBucket = tuple[float, int]


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HealthResponse(ApiModel):
    status: str


class FindingGroupSummary(ApiModel):
    id: str
    title: str
    priority: str
    score: int
    status: str
    owner: str
    asset_ref: str


class FindingGroupDetail(ApiModel):
    group: dict[str, Any]


class RiskReportResponse(ApiModel):
    markdown: str


def create_app(settings: Settings | None = None) -> FastAPI:
    active_settings = settings or Settings()
    service = build_service(active_settings, read_only=True)
    buckets: dict[str, RateBucket] = {}
    api = FastAPI(
        title="AppSec Remediation Hub API",
        version=__version__,
        description="Read-only API for finding groups and risk summaries.",
    )

    def require_token(authorization: Annotated[str | None, Header()] = None) -> None:
        credential = active_settings.api_token
        if not credential or not credential.strip():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="API authentication is not configured.",
            )
        expected = f"Bearer {credential}".encode()
        if not authorization or not secrets.compare_digest(authorization.encode(), expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing or invalid bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    def require_workspace() -> None:
        if service.db_status()["state"] != "ready":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Workspace unavailable. Check arh db status.",
            )

    @api.middleware("http")
    async def security_headers_and_rate_limit(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window_start, count = buckets.get(client, (now, 0))
        if now - window_start > RATE_LIMIT_WINDOW_SECONDS:
            window_start, count = now, 0
        count += 1
        buckets[client] = (window_start, count)
        if count > RATE_LIMIT_REQUESTS:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "rate limit exceeded"},
            )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok")

    @api.get(
        "/finding-groups",
        response_model=list[FindingGroupSummary],
        dependencies=[Depends(require_token), Depends(require_workspace)],
    )
    def list_finding_groups() -> list[FindingGroupSummary]:
        return [
            FindingGroupSummary(
                id=group.id,
                title=group.title,
                priority=group.priority_class.value,
                score=group.score,
                status=group.status.value,
                owner=group.owner,
                asset_ref=group.asset_ref,
            )
            for group in service.queries.list_groups()
        ]

    @api.get(
        "/finding-groups/{group_id}",
        response_model=FindingGroupDetail,
        dependencies=[Depends(require_token), Depends(require_workspace)],
    )
    def get_finding_group(group_id: str) -> FindingGroupDetail:
        group = service.queries.get_group(group_id)
        if group is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"unknown finding group: {group_id}",
            )
        return FindingGroupDetail(group=group.model_dump(mode="json"))

    @api.get(
        "/reports/risk-summary",
        response_model=RiskReportResponse,
        dependencies=[Depends(require_token), Depends(require_workspace)],
    )
    def get_risk_summary() -> RiskReportResponse:
        return RiskReportResponse(markdown=service.render_risk_report())

    return api


app = create_app()
