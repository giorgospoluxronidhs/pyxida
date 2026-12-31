"""Refresh and CSRF cookie helpers.

``sa_refresh``: HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth.
``sa_csrf``: Secure; SameSite=Strict; Path=/; readable by JS (double-submit).
"""
from __future__ import annotations

from fastapi import Response

from app.core.config import Settings


def set_refresh_cookie(response: Response, token: str, settings: Settings, *, max_age: int | None = None) -> None:
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=token,
        max_age=max_age if max_age is not None else settings.refresh_token_ttl_s,
        path=settings.refresh_cookie_path,
        secure=settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )


def set_csrf_cookie(response: Response, token: str, settings: Settings, *, max_age: int | None = None) -> None:
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=token,
        max_age=max_age if max_age is not None else settings.refresh_token_ttl_s,
        path="/",
        secure=settings.cookie_secure,
        httponly=False,
        samesite="strict",
    )


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.set_cookie(
        key=settings.refresh_cookie_name, value="", max_age=0, path=settings.refresh_cookie_path,
        secure=settings.cookie_secure, httponly=True, samesite="strict",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name, value="", max_age=0, path="/",
        secure=settings.cookie_secure, httponly=False, samesite="strict",
    )
