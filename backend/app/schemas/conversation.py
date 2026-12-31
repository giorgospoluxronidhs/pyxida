from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from app.core.enums import ChatStatus, Sensitivity, ThreatCategory
from app.schemas.common import APIModel, StrictInput


class SourceRef(APIModel):
    label: str
    doc_id: str
    title: str
    source: str
    chunk_index: int
    score: float
    sensitivity: Sensitivity
    snippet: str | None = None


class MessageOut(APIModel):
    id: uuid.UUID
    role: Literal["user", "assistant"]
    content: str
    blocked: bool
    threat_category: ThreatCategory | None
    status: ChatStatus | None
    pii_redactions: int
    sources: list[SourceRef]
    request_id: uuid.UUID | None
    created_at: datetime
    integrity_ok: bool


class ConversationOut(APIModel):
    id: uuid.UUID
    title: str | None
    created_at: datetime
    updated_at: datetime
    message_count: int


class ConversationCreate(StrictInput):
    title: str | None = Field(default=None, max_length=120)


class ConversationUpdate(StrictInput):
    title: str = Field(min_length=1, max_length=120)


class ConversationMessagesOut(APIModel):
    conversation: ConversationOut
    items: list[MessageOut]
