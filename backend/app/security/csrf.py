"""CSRF defence for cookie-authenticated endpoints: double-submit token + Origin check."""
from __future__ import annotations

import hmac
import secrets
from urllib.parse import urlsplit

from fastapi import Request

from app.core.config import Settings
from app.core.errors import CSRFError


def issue_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def _normalize_origin(value: str) -> str | None:
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    host = parts.hostname.lower()
    default_port = {"http": 80, "https": 443}.get(parts.scheme.lower())
    try:
        port = parts.port
    except ValueError:
        return None
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    return f"{parts.scheme.lower()}://{netloc}"


def origin_allowed(origin: str, settings: Settings) -> bool:
    expected = _normalize_origin(settings.public_origin)
    got = _normalize_origin(origin)
    return expected is not None and got is not None and hmac.compare_digest(expected, got)


def check_origin(request: Request, settings: Settings) -> None:
    """Reject requests whose Origin header is present and not the public origin.

    Non-browser clients (eval harness, curl) send no Origin; browsers always send it
    on cross-site POSTs, so a present-but-wrong Origin is a reliable CSRF signal.
    """
    origin = request.headers.get("origin")
    if origin is None:
        return
    if origin == "null" or not origin_allowed(origin, settings):
        raise CSRFError()


def verify_csrf(request: Request, settings: Settings) -> None:
    check_origin(request, settings)
    header = request.headers.get(settings.csrf_header_name)
    cookie = request.cookies.get(settings.csrf_cookie_name)
    if not header or not cookie or len(header) > 256 or len(cookie) > 256:
        raise CSRFError()
    if not hmac.compare_digest(header.encode(), cookie.encode()):
        raise CSRFError()
