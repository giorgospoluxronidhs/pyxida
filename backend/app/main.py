"""FastAPI application factory (DESIGN.md §6.6 ``create_app``).

``app.state``: settings, db_engine, session_factory, redis, engines, cipher, audit,
metrics_recorder. When ``engines`` is not supplied, the lifespan lazily imports
``app.ai.factory.build_ai_engines`` and awaits ``engines.startup()``.
"""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from redis.asyncio import Redis

from app.ai.contracts import AIEngines
from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.errors import install_exception_handlers
from app.core.logging import configure_logging
from app.db.session import create_engine, create_session_factory
from app.security.crypto import MessageCipher, StaticKeyProvider
from app.security.middleware import RequestContextMiddleware
from app.services.audit_service import AuditService
from app.services.metrics_service import MetricsRecorder

logger = logging.getLogger("app.main")


def build_redis(settings: Settings) -> Redis:
    return Redis.from_url(
        settings.redis_url.get_secret_value(),
        decode_responses=True,
        socket_timeout=3.0,
        socket_connect_timeout=3.0,
        health_check_interval=30,
    )


def startup_warnings(settings: Settings) -> None:
    if settings.demo_mode and settings.is_production:
        logger.warning("DEMO_MODE is enabled with ENVIRONMENT=production: demo credentials are exposed "
                       "via /api/v1/auth/demo-accounts")
    if settings.eval_mode_enabled:
        logger.warning("EVAL_MODE_ENABLED=true: the X-Eval-Profile override and rate-limit bypass are active "
                       "for holders of EVAL_MODE_KEY")
    if not settings.cookie_secure:
        logger.warning("COOKIE_SECURE=false: auth cookies will be sent over plain HTTP")
    if settings.expose_api_docs and settings.is_production:
        logger.warning("EXPOSE_API_DOCS=true in production")


def create_app(
    settings: Settings | None = None,
    *,
    engines: AIEngines | None = None,
    redis: Redis | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, extra_secrets=[
        settings.canary_token.get_secret_value(),
        settings.jwt_secret.get_secret_value(),
        settings.audit_hmac_key.get_secret_value(),
        settings.openai_api_key.get_secret_value(),
    ])

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db_engine = create_engine(settings)
        session_factory = create_session_factory(db_engine)
        redis_client = redis if redis is not None else build_redis(settings)
        owns_engines = engines is None
        ai: AIEngines
        if engines is None:
            from app.ai.factory import build_ai_engines  # lazy: keeps tests/builds free of the real engines

            ai = build_ai_engines(settings)
            await ai.startup()
        else:
            ai = engines
        app.state.settings = settings
        app.state.db_engine = db_engine
        app.state.session_factory = session_factory
        app.state.redis = redis_client
        app.state.engines = ai
        app.state.cipher = MessageCipher(
            StaticKeyProvider(settings.encryption_keys, settings.message_encryption_active_key_id)
        )
        app.state.audit = AuditService(session_factory, settings)
        app.state.metrics_recorder = MetricsRecorder(session_factory)
        startup_warnings(settings)
        logger.info("application started", extra={"environment": settings.environment})
        try:
            yield
        finally:
            if owns_engines:
                try:
                    await ai.aclose()
                except Exception:  # noqa: BLE001
                    logger.warning("error while closing AI engines")
            if redis is None:
                await redis_client.aclose()
            await db_engine.dispose()

    docs = settings.expose_api_docs
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/api/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
        swagger_ui_oauth2_redirect_url=None,
    )
    # Settings are available before startup too (used by dependencies in tests).
    app.state.settings = settings
    install_exception_handlers(app)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(api_router)
    return app


_app: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """``uvicorn app.main:app`` support without building the app at import time."""
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)
