"""Shared FastAPI dependencies: app-state accessors and service factories."""
from __future__ import annotations

from fastapi import Depends, Request
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.contracts import AIEngines
from app.core.config import Settings
from app.core.request_context import RequestContext, get_request_context
from app.db.session import get_session
from app.security.crypto import MessageCipher
from app.security.rate_limit import RateLimiter
from app.services.audit_service import AuditService
from app.services.metrics_service import MetricsRecorder


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_redis(request: Request) -> Redis:
    return request.app.state.redis


def get_engines(request: Request) -> AIEngines:
    return request.app.state.engines


def get_cipher(request: Request) -> MessageCipher:
    return request.app.state.cipher


def get_rate_limiter(request: Request) -> RateLimiter:
    return RateLimiter(request.app.state.redis, request.app.state.settings)


def get_metrics_recorder(request: Request) -> MetricsRecorder:
    return request.app.state.metrics_recorder


def get_audit(request: Request, ctx: RequestContext = Depends(get_request_context)) -> AuditService:
    return request.app.state.audit.bind(ctx)


def get_auth_service(
    request: Request,
    session: AsyncSession = Depends(get_session),
    ctx: RequestContext = Depends(get_request_context),
    audit: AuditService = Depends(get_audit),
):
    from app.services.auth_service import AuthService

    return AuthService(session, request.app.state.settings, request.app.state.redis, audit, ctx)


def get_user_service(
    request: Request,
    session: AsyncSession = Depends(get_session),
    audit: AuditService = Depends(get_audit),
):
    from app.services.user_service import UserService

    return UserService(session, request.app.state.settings, audit)


def get_conversation_service(
    request: Request,
    session: AsyncSession = Depends(get_session),
    audit: AuditService = Depends(get_audit),
):
    from app.services.conversation_service import ConversationService

    return ConversationService(session, request.app.state.engines, request.app.state.cipher, audit)


def get_chat_service(
    request: Request,
    session: AsyncSession = Depends(get_session),
    audit: AuditService = Depends(get_audit),
):
    from app.services.chat_service import ChatService

    st = request.app.state
    return ChatService(
        session, st.engines, st.cipher, RateLimiter(st.redis, st.settings), audit, st.metrics_recorder, st.settings,
        texts=getattr(st, "chat_texts", None),
    )


def get_document_service(
    request: Request,
    session: AsyncSession = Depends(get_session),
    audit: AuditService = Depends(get_audit),
):
    from app.services.document_service import DocumentService

    st = request.app.state
    return DocumentService(
        session, st.engines, st.settings, audit, RateLimiter(st.redis, st.settings),
        media_detector=getattr(st, "media_detector", None),
    )
