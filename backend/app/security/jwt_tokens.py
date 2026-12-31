"""HS256 access tokens with full claim validation (DESIGN.md §6.6 JWT claims)."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt

from app.core.config import Settings
from app.core.enums import Role

ALGORITHM = "HS256"


class AccessTokenError(Exception):
    reason = "invalid"


class AccessTokenExpired(AccessTokenError):
    reason = "expired"


class AccessTokenInvalid(AccessTokenError):
    def __init__(self, reason: str = "invalid") -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class AccessClaims:
    sub: uuid.UUID
    role: Role
    ver: int
    jti: str
    iat: int
    exp: int


def create_access_token(
    *, user_id: uuid.UUID, role: Role | str, token_version: int, settings: Settings, now: int | None = None
) -> tuple[str, str, int]:
    """Return ``(token, jti, exp)``."""
    iat = int(now if now is not None else time.time())
    exp = iat + settings.access_token_ttl_s
    jti = uuid.uuid4().hex
    claims: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "sub": str(user_id),
        "role": str(Role(role)),
        "ver": int(token_version),
        "jti": jti,
        "type": "access",
        "iat": iat,
        "nbf": iat,
        "exp": exp,
    }
    token = jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm=ALGORITHM, headers={"typ": "JWT"})
    return token, jti, exp


def decode_access_token(token: str, settings: Settings) -> AccessClaims:
    if not token or len(token) > 4096:
        raise AccessTokenInvalid("malformed")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise AccessTokenInvalid("malformed") from exc
    if header.get("alg") != ALGORITHM:
        raise AccessTokenInvalid("algorithm")
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[ALGORITHM],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            leeway=settings.jwt_leeway_s,
            options={"require": ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AccessTokenExpired("expired") from exc
    except jwt.InvalidSignatureError as exc:
        raise AccessTokenInvalid("signature") from exc
    except jwt.PyJWTError as exc:
        raise AccessTokenInvalid("claims") from exc
    if claims.get("type") != "access":
        raise AccessTokenInvalid("type")
    try:
        sub = uuid.UUID(str(claims["sub"]))
        role = Role(claims.get("role"))
        ver = claims.get("ver")
        if not isinstance(ver, int) or isinstance(ver, bool):
            raise ValueError("ver")
        jti = str(claims["jti"])
        if not (8 <= len(jti) <= 64):
            raise ValueError("jti")
    except (ValueError, KeyError, TypeError) as exc:
        raise AccessTokenInvalid("claims") from exc
    return AccessClaims(sub=sub, role=role, ver=ver, jti=jti, iat=int(claims["iat"]), exp=int(claims["exp"]))


def decode_access_token_ignoring_expiry(token: str, settings: Settings) -> AccessClaims | None:
    """Used by logout to denylist a (possibly expired) but authentic token."""
    try:
        return decode_access_token(token, settings)
    except AccessTokenExpired:
        return None
    except AccessTokenError:
        return None
