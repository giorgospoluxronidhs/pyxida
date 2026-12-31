from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response, status

from app.api.deps import get_conversation_service
from app.schemas.common import Page
from app.schemas.conversation import (
    ConversationCreate,
    ConversationMessagesOut,
    ConversationOut,
    ConversationUpdate,
)
from app.security.dependencies import CurrentUser, require_permission
from app.security.rbac import Permission
from app.services.conversation_service import ConversationService

router = APIRouter(prefix="/conversations", tags=["conversations"])
_owner = require_permission(Permission.CONVERSATION_OWN)


@router.get("", response_model=Page[ConversationOut])
async def list_conversations(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=100_000),
    user: CurrentUser = Depends(_owner),
    service: ConversationService = Depends(get_conversation_service),
) -> Page[ConversationOut]:
    return await service.list(user, limit=limit, offset=offset)


@router.post("", response_model=ConversationOut, status_code=status.HTTP_201_CREATED)
async def create_conversation(
    body: ConversationCreate,
    user: CurrentUser = Depends(_owner),
    service: ConversationService = Depends(get_conversation_service),
) -> ConversationOut:
    return await service.create(user, body.title)


@router.get("/{conversation_id}", response_model=ConversationOut)
async def get_conversation(
    conversation_id: uuid.UUID,
    user: CurrentUser = Depends(_owner),
    service: ConversationService = Depends(get_conversation_service),
) -> ConversationOut:
    return await service.get(conversation_id, user)


@router.patch("/{conversation_id}", response_model=ConversationOut)
async def rename_conversation(
    conversation_id: uuid.UUID,
    body: ConversationUpdate,
    user: CurrentUser = Depends(_owner),
    service: ConversationService = Depends(get_conversation_service),
) -> ConversationOut:
    return await service.rename(conversation_id, user, body.title)


@router.delete("/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_conversation(
    conversation_id: uuid.UUID,
    user: CurrentUser = Depends(_owner),
    service: ConversationService = Depends(get_conversation_service),
) -> Response:
    await service.delete(conversation_id, user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{conversation_id}/messages", response_model=ConversationMessagesOut)
async def conversation_messages(
    conversation_id: uuid.UUID,
    user: CurrentUser = Depends(_owner),
    service: ConversationService = Depends(get_conversation_service),
) -> ConversationMessagesOut:
    return await service.messages_for(conversation_id, user)
