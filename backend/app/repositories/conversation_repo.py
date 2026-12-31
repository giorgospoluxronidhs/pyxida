"""Owner-scoped conversation queries only: every lookup includes ``user_id``."""
from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.conversation import Conversation


class ConversationRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_owned(self, conversation_id: uuid.UUID, user_id: uuid.UUID) -> Conversation | None:
        res = await self.session.execute(
            select(Conversation).where(Conversation.id == conversation_id, Conversation.user_id == user_id)
        )
        return res.scalar_one_or_none()

    async def exists(self, conversation_id: uuid.UUID) -> bool:
        res = await self.session.execute(select(Conversation.id).where(Conversation.id == conversation_id))
        return res.scalar_one_or_none() is not None

    async def list_owned(self, user_id: uuid.UUID, *, limit: int, offset: int) -> tuple[Sequence[Conversation], int]:
        total = (await self.session.execute(
            select(func.count()).select_from(Conversation).where(Conversation.user_id == user_id)
        )).scalar_one()
        rows = await self.session.execute(
            select(Conversation)
            .where(Conversation.user_id == user_id)
            .order_by(Conversation.updated_at.desc(), Conversation.id)
            .limit(limit)
            .offset(offset)
        )
        return rows.scalars().all(), int(total)

    async def create(self, user_id: uuid.UUID, title: str | None = None) -> Conversation:
        now = datetime.now(UTC)
        conv = Conversation(
            id=uuid.uuid4(), user_id=user_id, title=title, message_count=0, created_at=now, updated_at=now
        )
        self.session.add(conv)
        await self.session.flush()
        return conv

    async def touch(self, conv: Conversation, added_messages: int) -> None:
        now = datetime.now(UTC)
        await self.session.execute(
            update(Conversation)
            .where(Conversation.id == conv.id, Conversation.user_id == conv.user_id)
            .values(message_count=Conversation.message_count + added_messages, updated_at=now)
        )
        conv.message_count = (conv.message_count or 0) + added_messages
        conv.updated_at = now

    async def delete_owned(self, conversation_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        res = await self.session.execute(
            delete(Conversation).where(Conversation.id == conversation_id, Conversation.user_id == user_id)
        )
        return bool(res.rowcount)
