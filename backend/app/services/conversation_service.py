"""Conversations: owner-scoped CRUD, decryption for the owner only, message_accessed audit.

Nobody decrypts another user's messages, including admins (R14). Ownership failures
return 404 (R12) and are audited as ``rbac_denied`` with ``reason=ownership``.
"""
from __future__ import annotations

import asyncio
import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.contracts import AIEngines
from app.core.enums import AuditEventType, Severity
from app.core.errors import ConversationNotFoundError
from app.models.conversation import Conversation
from app.models.message import Message
from app.repositories.conversation_repo import ConversationRepository
from app.repositories.message_repo import MessageRepository
from app.schemas.common import Page
from app.schemas.conversation import ConversationMessagesOut, ConversationOut, MessageOut, SourceRef
from app.security.crypto import EncryptedBlob, MessageCipher, MessageIntegrityError
from app.security.dependencies import CurrentUser
from app.services.audit_service import AuditService

INTEGRITY_FAILED_TEXT = "[integrity check failed]"


def source_refs(raw: Sequence[dict[str, Any]] | None) -> list[SourceRef]:
    out: list[SourceRef] = []
    for item in raw or []:
        try:
            out.append(SourceRef(
                label=str(item["label"]), doc_id=str(item["doc_id"]), title=str(item["title"]),
                source=str(item["source"]), chunk_index=int(item["chunk_index"]), score=float(item["score"]),
                sensitivity=item["sensitivity"], snippet=item.get("snippet"),
            ))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def message_out(msg: Message, content: str, *, integrity_ok: bool = True,
                sources: list[SourceRef] | None = None) -> MessageOut:
    return MessageOut(
        id=msg.id, role=msg.role, content=content, blocked=msg.blocked,  # type: ignore[arg-type]
        threat_category=msg.threat_category, status=msg.status,  # type: ignore[arg-type]
        pii_redactions=msg.pii_redactions,
        sources=sources if sources is not None else source_refs(msg.sources),
        request_id=msg.request_id, created_at=msg.created_at, integrity_ok=integrity_ok,
    )


def decrypt_message(cipher: MessageCipher, msg: Message) -> str:
    return cipher.decrypt(
        EncryptedBlob(key_id=msg.key_id, ciphertext=bytes(msg.ciphertext)),
        conversation_id=msg.conversation_id, user_id=msg.user_id, message_id=msg.id,
    )


class ConversationService:
    def __init__(self, session: AsyncSession, engines: AIEngines, cipher: MessageCipher, audit: AuditService) -> None:
        self.session = session
        self.engines = engines
        self.cipher = cipher
        self.audit = audit
        self.conversations = ConversationRepository(session)
        self.messages = MessageRepository(session)

    async def _redact_title(self, title: str | None) -> str | None:
        if title is None:
            return None
        title = " ".join(title.split())
        if not title:
            return None
        result = await asyncio.to_thread(self.engines.pii.redact, title, direction="input")
        return result.text[:120]

    async def get_owned_or_404(self, conversation_id: uuid.UUID, user: CurrentUser) -> Conversation:
        conv = await self.conversations.get_owned(conversation_id, user.id)
        if conv is None:
            await self.audit.log(
                AuditEventType.RBAC_DENIED, severity=Severity.HIGH, user=user,
                metadata={"reason": "ownership", "resource": "conversation", "resource_id": str(conversation_id)},
            )
            raise ConversationNotFoundError()
        return conv

    async def list(self, user: CurrentUser, *, limit: int, offset: int) -> Page[ConversationOut]:
        rows, total = await self.conversations.list_owned(user.id, limit=limit, offset=offset)
        return Page[ConversationOut](
            items=[ConversationOut.model_validate(c) for c in rows], total=total, limit=limit, offset=offset
        )

    async def create(self, user: CurrentUser, title: str | None) -> ConversationOut:
        conv = await self.conversations.create(user.id, await self._redact_title(title))
        await self.session.commit()
        return ConversationOut.model_validate(conv)

    async def get(self, conversation_id: uuid.UUID, user: CurrentUser) -> ConversationOut:
        return ConversationOut.model_validate(await self.get_owned_or_404(conversation_id, user))

    async def rename(self, conversation_id: uuid.UUID, user: CurrentUser, title: str) -> ConversationOut:
        conv = await self.get_owned_or_404(conversation_id, user)
        conv.title = await self._redact_title(title)
        await self.session.commit()
        return ConversationOut.model_validate(conv)

    async def delete(self, conversation_id: uuid.UUID, user: CurrentUser) -> None:
        conv = await self.get_owned_or_404(conversation_id, user)
        count = conv.message_count
        await self.conversations.delete_owned(conv.id, user.id)
        await self.session.commit()
        await self.audit.log(
            AuditEventType.CONVERSATION_DELETED, user=user,
            metadata={"conversation_id": str(conversation_id), "message_count": count},
        )

    async def messages_for(self, conversation_id: uuid.UUID, user: CurrentUser) -> ConversationMessagesOut:
        conv = await self.get_owned_or_404(conversation_id, user)
        rows = await self.messages.list_for_conversation(conv.id, user.id)
        items: list[MessageOut] = []
        failures: list[str] = []
        for msg in rows:
            try:
                content, ok = decrypt_message(self.cipher, msg), True
            except MessageIntegrityError:
                content, ok = INTEGRITY_FAILED_TEXT, False
                failures.append(str(msg.id))
            items.append(message_out(msg, content, integrity_ok=ok))
        await self.audit.log(
            AuditEventType.MESSAGE_ACCESSED, user=user,
            metadata={"conversation_id": str(conv.id), "message_count": len(rows)},
        )
        if failures:
            await self.audit.log(
                AuditEventType.INTEGRITY_FAILURE, severity=Severity.CRITICAL, user=user,
                metadata={"conversation_id": str(conv.id), "message_ids": failures[:20], "count": len(failures)},
            )
        return ConversationMessagesOut(conversation=ConversationOut.model_validate(conv), items=items)
