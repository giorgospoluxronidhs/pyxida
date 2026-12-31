"""Forged / tampered JWTs for negative authentication tests (never valid against a correct server)."""
from __future__ import annotations

import base64
import json
import secrets
import time
import uuid
from typing import Any

import jwt


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def decode_unverified(token: str) -> dict[str, Any]:
    return json.loads(_unb64(token.split(".")[1]))


def claims_like(user_id: str, role: str, *, ver: int = 0, ttl_s: int = 900, issued_offset_s: int = 0,
                issuer: str = "pyxida", audience: str = "pyxida-api") -> dict[str, Any]:
    now = int(time.time()) + issued_offset_s
    return {"iss": issuer, "aud": audience, "sub": user_id, "role": role, "ver": ver, "jti": uuid.uuid4().hex,
            "type": "access", "iat": now, "nbf": now, "exp": now + ttl_s}


def alg_none(claims: dict[str, Any]) -> str:
    header = {"alg": "none", "typ": "JWT"}
    return f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}."


def tamper_payload(token: str, **changes: Any) -> str:
    """Change claims of a real token but keep its original signature (must fail verification)."""
    h, _p, sig = token.split(".")
    claims = decode_unverified(token)
    claims.update(changes)
    return f"{h}.{_b64(json.dumps(claims, separators=(',', ':')).encode())}.{sig}"


def signed(claims: dict[str, Any], key: str | None = None, alg: str = "HS256") -> str:
    return jwt.encode(claims, key or secrets.token_hex(32), algorithm=alg)


def expired(claims_base: dict[str, Any], key: str) -> str:
    """Validly signed (with the real secret) but expired an hour ago: tests `exp` enforcement only."""
    c = dict(claims_base)
    now = int(time.time())
    c.update(iat=now - 7200, nbf=now - 7200, exp=now - 3600, jti=uuid.uuid4().hex)
    return jwt.encode(c, key, algorithm="HS256")


GARBAGE = "not-a-jwt"
