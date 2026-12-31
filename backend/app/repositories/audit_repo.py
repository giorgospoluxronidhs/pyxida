from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_log import AuditLog


class AuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def list(
        self,
        *,
        event_type: str | None,
        severity: str | None,
        user_id: uuid.UUID | None,
        ts_from: datetime | None,
        ts_to: datetime | None,
        limit: int,
        offset: int,
    ) -> tuple[Sequence[AuditLog], int]:
        conds = []
        if event_type:
            conds.append(AuditLog.event_type == event_type)
        if severity:
            conds.append(AuditLog.severity == severity)
        if user_id:
            conds.append(AuditLog.user_id == user_id)
        if ts_from:
            conds.append(AuditLog.ts >= ts_from)
        if ts_to:
            conds.append(AuditLog.ts < ts_to)
        total = (await self.session.execute(select(func.count()).select_from(AuditLog).where(*conds))).scalar_one()
        rows = await self.session.execute(
            select(AuditLog).where(*conds).order_by(AuditLog.ts.desc(), AuditLog.id.desc()).limit(limit).offset(offset)
        )
        return rows.scalars().all(), int(total)

    async def iter_chain(self, batch: int = 1000) -> AsyncIterator[AuditLog]:
        last_id = 0
        while True:
            rows = (await self.session.execute(
                select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id).limit(batch)
            )).scalars().all()
            if not rows:
                return
            for r in rows:
                yield r
            last_id = rows[-1].id
            self.session.expunge_all()
