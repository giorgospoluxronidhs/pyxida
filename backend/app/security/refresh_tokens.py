"""Opaque refresh tokens: 256-bit random, stored only as their SHA-256 hex digest."""
from __future__ import annotations

import hashlib
import secrets


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def looks_like_refresh_token(token: str | None) -> bool:
    return bool(token) and 16 <= len(token or "") <= 128 and all(c.isalnum() or c in "-_" for c in token or "")
