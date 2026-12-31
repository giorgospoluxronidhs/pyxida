from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.message import Message


class MessageRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def add(self, message: Message) -> None:
        self.session.add(message)

    async def flush(self) -> None:
        await self.session.flush()

    async def list_for_conversation(self, conversation_id: uuid.UUID, user_id: uuid.UUID) -> Sequence[Message]:
        res = await self.session.execute(
            select(Message)
            .where(Message.conversation_id == conversation_id, Message.user_id == user_id)
            .order_by(Message.created_at, Message.role.desc())
        )
        return res.scalars().all()

    async def recent_for_history(
        self, conversation_id: uuid.UUID, user_id: uuid.UUID, limit: int
    ) -> Sequence[Message]:
        """Last ``limit`` non-blocked messages, returned oldest-first."""
        if limit <= 0:
            return []
        res = await self.session.execute(
            select(Message)
            .where(
                Message.conversation_id == conversation_id,
                Message.user_id == user_id,
                Message.blocked.is_(False),
            )
            .order_by(Message.created_at.desc(), Message.role)
            .limit(limit)
        )
        return list(reversed(res.scalars().all()))

    async def iter_not_under_key(
        self, active_key_id: str, *, after_id: uuid.UUID | None = None, batch: int = 500
    ) -> Sequence[Message]:
        q = select(Message).where(Message.key_id != active_key_id)
        if after_id is not None:
            q = q.where(Message.id > after_id)
        res = await self.session.execute(q.order_by(Message.id).limit(batch))
        return res.scalars().all()

    async def update_ciphertext(self, message_id: uuid.UUID, key_id: str, ciphertext: bytes) -> None:
        await self.session.execute(
            update(Message).where(Message.id == message_id).values(key_id=key_id, ciphertext=ciphertext)
        )
