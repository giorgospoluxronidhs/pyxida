from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_session
from app.schemas.metrics import MetricsSummary, SecurityConfigOut, Timeseries
from app.security.dependencies import CurrentUser, require_permission
from app.security.rbac import Permission
from app.services.metrics_service import MetricsService

router = APIRouter(prefix="/admin", tags=["admin"])
_metrics = require_permission(Permission.METRICS_READ)
WindowQ = Literal["1h", "24h", "7d", "30d", "all"]


def _service(request: Request, session: AsyncSession = Depends(get_session)) -> MetricsService:
    return MetricsService(session, request.app.state.settings)


@router.get("/metrics/summary", response_model=MetricsSummary, response_model_by_alias=True)
async def metrics_summary(
    window: WindowQ = Query("24h"),
    exclude_eval: bool = Query(False),
    _user: CurrentUser = Depends(_metrics),
    service: MetricsService = Depends(_service),
) -> MetricsSummary:
    return await service.summary(window, exclude_eval)


@router.get("/metrics/timeseries", response_model=Timeseries)
async def metrics_timeseries(
    window: WindowQ = Query("24h"),
    exclude_eval: bool = Query(False),
    _user: CurrentUser = Depends(_metrics),
    service: MetricsService = Depends(_service),
) -> Timeseries:
    return await service.timeseries(window, exclude_eval)


@router.get("/config", response_model=SecurityConfigOut)
async def security_config(
    _user: CurrentUser = Depends(_metrics),
    service: MetricsService = Depends(_service),
) -> SecurityConfigOut:
    return service.security_config()
