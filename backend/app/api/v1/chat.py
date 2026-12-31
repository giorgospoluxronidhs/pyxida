from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.api.deps import get_app_settings, get_chat_service
from app.core.config import Settings
from app.core.errors import ValidationAppError
from app.core.request_context import RequestContext, get_request_context
from app.schemas.chat import ChatRequest, ChatResponse
from app.security.dependencies import CurrentUser, require_permission
from app.security.eval_mode import resolve_eval_context
from app.security.rbac import Permission
from app.services.chat_service import ChatService

router = APIRouter(tags=["chat"])


@router.post("/chat", response_model=ChatResponse)
async def chat(
    body: ChatRequest,
    request: Request,
    user: CurrentUser = Depends(require_permission(Permission.CHAT_USE)),
    ctx: RequestContext = Depends(get_request_context),
    settings: Settings = Depends(get_app_settings),
    service: ChatService = Depends(get_chat_service),
) -> ChatResponse:
    if len(body.message) > settings.max_request_chars:
        raise ValidationAppError(details=[{
            "loc": ["body", "message"], "msg": f"at most {settings.max_request_chars} characters",
            "type": "string_too_long",
        }])
    ctx.eval = resolve_eval_context(request, settings)
    return await service.handle(user, body, ctx)
