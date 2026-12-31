from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.repositories.document_repo import DocumentRepository
from app.schemas.health import KnowledgeBaseOut, LiveOut, ReadyOut

router = APIRouter(prefix="/health", tags=["health"])
logger = logging.getLogger("app.health")
VERSION = "1.0.0"
CHECK_TIMEOUT_S = 3.0


@router.get("/live", response_model=LiveOut)
async def live() -> LiveOut:
    return LiveOut()


@router.get("/ready", response_model=ReadyOut, responses={503: {"model": ReadyOut}})
async def ready(request: Request) -> JSONResponse:
    st = request.app.state
    checks: dict[str, str] = {}
    documents = 0

    async def _pg() -> int:
        async with st.session_factory() as session:
            await session.execute(text("SELECT 1"))
            return await DocumentRepository(session).count_indexed()

    try:
        documents = await asyncio.wait_for(_pg(), CHECK_TIMEOUT_S)
        checks["postgres"] = "ok"
    except Exception:  # noqa: BLE001
        checks["postgres"] = "fail"
    try:
        await asyncio.wait_for(st.redis.ping(), CHECK_TIMEOUT_S)
        checks["redis"] = "ok"
    except Exception:  # noqa: BLE001
        checks["redis"] = "fail"
    try:
        health = await asyncio.wait_for(st.engines.health(), CHECK_TIMEOUT_S)
        checks["qdrant"] = "ok" if health.get("qdrant", False) else "fail"
    except Exception:  # noqa: BLE001
        checks["qdrant"] = "fail"
    ok = all(v == "ok" for v in checks.values())
    if not ok:
        logger.warning("readiness degraded", extra={k: v for k, v in checks.items()})
    body = ReadyOut(
        status="ok" if ok else "degraded", checks=checks,  # type: ignore[arg-type]
        knowledge_base=KnowledgeBaseOut(documents=documents), version=VERSION,
    )
    return JSONResponse(status_code=200 if ok else 503, content=body.model_dump(mode="json"))
