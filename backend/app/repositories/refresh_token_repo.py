from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.refresh_token import RefreshToken


class RefreshTokenRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def add(self, token: RefreshToken) -> None:
        self.session.add(token)

    async def get_by_hash_for_update(self, token_hash: str) -> RefreshToken | None:
        res = await self.session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash).with_for_update()
        )
        return res.scalar_one_or_none()

    async def revoke_family(self, family_id: uuid.UUID, reason: str) -> int:
        res = await self.session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC), revoked_reason=reason)
        )
        return int(res.rowcount or 0)

    async def revoke_all_for_user(self, user_id: uuid.UUID, reason: str) -> int:
        res = await self.session.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC), revoked_reason=reason)
        )
        return int(res.rowcount or 0)

    async def purge_expired(self, older_than: datetime) -> int:
        res = await self.session.execute(delete(RefreshToken).where(RefreshToken.expires_at < older_than))
        return int(res.rowcount or 0)
