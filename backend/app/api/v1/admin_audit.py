from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_audit
from app.core.enums import AuditEventType, Role, Severity
from app.db.session import get_session
from app.repositories.audit_repo import AuditRepository
from app.schemas.audit import AuditEventOut, ChainVerificationOut
from app.schemas.common import Page
from app.security.dependencies import CurrentUser, require_permission
from app.security.rbac import Permission
from app.services.audit_service import AuditService

router = APIRouter(prefix="/admin/audit", tags=["admin"])
_auditor = require_permission(Permission.AUDIT_READ)


@router.get("", response_model=Page[AuditEventOut])
async def list_audit(
    event_type: AuditEventType | None = Query(None),
    severity: Severity | None = Query(None),
    user_id: uuid.UUID | None = Query(None),
    from_: datetime | None = Query(None, alias="from"),
    to: datetime | None = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    _user: CurrentUser = Depends(_auditor),
    session: AsyncSession = Depends(get_session),
) -> Page[AuditEventOut]:
    rows, total = await AuditRepository(session).list(
        event_type=event_type.value if event_type else None, severity=severity.value if severity else None,
        user_id=user_id, ts_from=from_, ts_to=to, limit=limit, offset=offset,
    )
    items = [
        AuditEventOut(
            id=r.id, ts=r.ts, user_id=r.user_id, username=r.username,
            role=Role(r.role) if r.role in Role._value2member_map_ else None,
            event_type=r.event_type, severity=r.severity, ip=r.ip, endpoint=r.endpoint,  # type: ignore[arg-type]
            request_id=r.request_id, metadata=r.metadata_ or {}, prev_hash=r.prev_hash, hash=r.hash,
        )
        for r in rows
    ]
    return Page[AuditEventOut](items=items, total=total, limit=limit, offset=offset)


@router.get("/verify", response_model=ChainVerificationOut)
async def verify_audit_chain(
    user: CurrentUser = Depends(_auditor),
    audit: AuditService = Depends(get_audit),
) -> ChainVerificationOut:
    result = await audit.verify_chain()
    await audit.log(
        AuditEventType.AUDIT_CHAIN_VERIFIED,
        severity=Severity.INFO if result.valid else Severity.CRITICAL,
        user=user,
        metadata={"valid": result.valid, "checked": result.checked, "first_invalid_id": result.first_invalid_id,
                  "reason": result.reason, "head_id": result.head_id, "head_hash": result.head_hash},
    )
    return result
