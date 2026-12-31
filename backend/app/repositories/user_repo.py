from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get(self, user_id: uuid.UUID) -> User | None:
        return await self.session.get(User, user_id)

    async def get_for_update(self, user_id: uuid.UUID) -> User | None:
        res = await self.session.execute(
            select(User).where(User.id == user_id).with_for_update().execution_options(populate_existing=True)
        )
        return res.scalar_one_or_none()

    async def get_by_username(self, username: str) -> User | None:
        res = await self.session.execute(select(User).where(func.lower(User.username) == username.lower()))
        return res.scalar_one_or_none()

    async def list(self, *, role: str | None, limit: int, offset: int) -> tuple[Sequence[User], int]:
        q = select(User)
        cq = select(func.count()).select_from(User)
        if role:
            q = q.where(User.role == role)
            cq = cq.where(User.role == role)
        total = (await self.session.execute(cq)).scalar_one()
        rows = (await self.session.execute(q.order_by(User.created_at, User.username).limit(limit).offset(offset)))
        return rows.scalars().all(), int(total)

    async def count_active_admins(self) -> int:
        res = await self.session.execute(
            select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True))
        )
        return int(res.scalar_one())

    async def list_demo(self) -> Sequence[User]:
        res = await self.session.execute(
            select(User).where(User.is_demo.is_(True), User.is_active.is_(True)).order_by(User.username)
        )
        return res.scalars().all()

    async def bump_token_version(self, user_id: uuid.UUID) -> None:
        await self.session.execute(
            update(User).where(User.id == user_id).values(token_version=User.token_version + 1, updated_at=func.now())
        )

    def add(self, user: User) -> None:
        self.session.add(user)
