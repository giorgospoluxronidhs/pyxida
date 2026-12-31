"""Application error hierarchy and the uniform error envelope (DESIGN.md §5.1).

Every non-2xx response produced by the API has the shape::

    {"error": {"code": "...", "message": "...", "request_id": "uuid", "details": null}}

Handlers never echo request input (422 ``input``/``ctx`` are stripped) and never
include stack traces.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.ai.errors import (
    AIEngineError,
    DocumentParseError,
    GuardrailUnavailableError,
    UnsupportedDocumentError,
)

logger = logging.getLogger("app.errors")


class AppError(Exception):
    """Base class for errors that map to an error envelope."""

    status_code: int = 500
    code: str = "internal_error"
    message: str = "An internal error occurred."

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        status_code: int | None = None,
        details: Any = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if message is not None:
            self.message = message
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.details = details
        self.headers = dict(headers or {})
        super().__init__(self.message)


class ValidationAppError(AppError):
    status_code = 422
    code = "validation_error"
    message = "The request is invalid."


class InvalidCredentialsError(AppError):
    status_code = 401
    code = "invalid_credentials"
    message = "Invalid username or password."


class NotAuthenticatedError(AppError):
    status_code = 401
    code = "not_authenticated"
    message = "Authentication is required."


class TokenExpiredError(AppError):
    status_code = 401
    code = "token_expired"
    message = "The access token has expired."


class TokenInvalidError(AppError):
    status_code = 401
    code = "token_invalid"
    message = "The access token is invalid."


class TokenRevokedError(AppError):
    status_code = 401
    code = "token_revoked"
    message = "The access token has been revoked."


class NoRefreshTokenError(AppError):
    status_code = 401
    code = "no_refresh_token"
    message = "No refresh token was provided."


class InvalidRefreshTokenError(AppError):
    status_code = 401
    code = "invalid_refresh_token"
    message = "The refresh token is invalid or expired."


class CSRFError(AppError):
    status_code = 403
    code = "csrf_failed"
    message = "CSRF validation failed."


class PermissionDeniedError(AppError):
    status_code = 403
    code = "rbac_denied"
    message = "You do not have permission to perform this action."


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"
    message = "The requested resource was not found."


class ConversationNotFoundError(NotFoundError):
    code = "conversation_not_found"
    message = "Conversation not found."


class DocumentNotFoundError(NotFoundError):
    code = "document_not_found"
    message = "Document not found."


class ConflictError(AppError):
    status_code = 409
    code = "conflict"
    message = "The request conflicts with the current state."


class DuplicateDocumentError(ConflictError):
    code = "duplicate_document"
    message = "A document with the same content has already been ingested."


class PayloadTooLargeError(AppError):
    status_code = 413
    code = "payload_too_large"
    message = "The uploaded file is too large."


class UnsupportedMediaTypeError(AppError):
    status_code = 415
    code = "unsupported_media_type"
    message = "Unsupported file type. Allowed: .txt, .md, .pdf."


class DocumentParseAppError(AppError):
    status_code = 422
    code = "document_parse_error"
    message = "The document could not be parsed."


class RateLimitedError(AppError):
    status_code = 429
    code = "rate_limited"
    message = "Too many requests. Please try again later."


class TooManyAttemptsError(AppError):
    status_code = 429
    code = "too_many_attempts"
    message = "Too many attempts. Please try again later."


class GuardrailUnavailableAppError(AppError):
    status_code = 503
    code = "guardrail_unavailable"
    message = "A required security check is temporarily unavailable."


class UpstreamUnavailableError(AppError):
    status_code = 503
    code = "upstream_unavailable"
    message = "An upstream service is temporarily unavailable."


class InternalError(AppError):
    status_code = 500
    code = "internal_error"
    message = "An internal error occurred."


# ── Envelope helpers ────────────────────────────────────────────────────────

_HTTP_CODE_MAP: dict[int, tuple[str, str]] = {
    400: ("bad_request", "The request is malformed."),
    401: ("not_authenticated", "Authentication is required."),
    403: ("rbac_denied", "You do not have permission to perform this action."),
    404: ("not_found", "The requested resource was not found."),
    405: ("method_not_allowed", "Method not allowed."),
    406: ("not_acceptable", "Not acceptable."),
    409: ("conflict", "The request conflicts with the current state."),
    413: ("payload_too_large", "The request body is too large."),
    415: ("unsupported_media_type", "Unsupported media type."),
    422: ("validation_error", "The request is invalid."),
    429: ("rate_limited", "Too many requests. Please try again later."),
    500: ("internal_error", "An internal error occurred."),
    503: ("upstream_unavailable", "An upstream service is temporarily unavailable."),
}


def request_id_of(request: Request | None) -> str | None:
    if request is None:
        return None
    return getattr(request.state, "request_id", None)


def error_body(code: str, message: str, request_id: str | None, details: Any = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "request_id": request_id, "details": details}}


def error_response(
    request: Request | None,
    *,
    status_code: int,
    code: str,
    message: str,
    details: Any = None,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=error_body(code, message, request_id_of(request), details),
        headers=dict(headers or {}),
    )


def sanitize_validation_errors(errors: Any) -> list[dict[str, Any]]:
    """Keep only ``loc``, ``msg`` and ``type``: never echo the request back."""
    out: list[dict[str, Any]] = []
    for err in errors or []:
        if not isinstance(err, Mapping):
            continue
        loc = [p if isinstance(p, (str, int)) else str(p) for p in err.get("loc", ())]
        msg = str(err.get("msg", ""))[:300]
        out.append({"loc": loc, "msg": msg, "type": str(err.get("type", "value_error"))[:64]})
    return out


def map_ai_error(exc: AIEngineError) -> AppError:
    if isinstance(exc, GuardrailUnavailableError):
        return GuardrailUnavailableAppError()
    if isinstance(exc, DocumentParseError):
        return DocumentParseAppError()
    if isinstance(exc, UnsupportedDocumentError):
        return UnsupportedMediaTypeError()
    if exc.code == "manifest_error":
        return InternalError()
    return UpstreamUnavailableError()


# ── Handlers ────────────────────────────────────────────────────────────────

async def _app_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, AppError)
    if exc.status_code >= 500:
        logger.warning("request failed", extra={"code": exc.code, "status": exc.status_code})
    return error_response(
        request,
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        details=exc.details,
        headers=exc.headers,
    )


async def _validation_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    return error_response(
        request,
        status_code=422,
        code="validation_error",
        message="The request is invalid.",
        details=sanitize_validation_errors(exc.errors()),
    )


async def _http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)
    code, message = _HTTP_CODE_MAP.get(exc.status_code, ("http_error", "The request could not be processed."))
    headers = dict(exc.headers or {})
    return error_response(request, status_code=exc.status_code, code=code, message=message, headers=headers)


async def _ai_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, AIEngineError)
    mapped = map_ai_error(exc)
    logger.warning("AI engine error", extra={"code": mapped.code, "error_type": type(exc).__name__})
    return error_response(request, status_code=mapped.status_code, code=mapped.code, message=mapped.message)


def install_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, _app_error_handler)
    app.add_exception_handler(RequestValidationError, _validation_handler)
    app.add_exception_handler(StarletteHTTPException, _http_exception_handler)
    app.add_exception_handler(AIEngineError, _ai_error_handler)
    # Unhandled exceptions are converted to a 500 envelope by RequestContextMiddleware
    # (app/security/middleware.py) so that X-Request-ID and no-store are always present.
