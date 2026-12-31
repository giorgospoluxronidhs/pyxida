"""Redis jti denylist: ``jwt:deny:{jti}`` with TTL = exp - now."""
from __future__ import annotations

import time

from redis.asyncio import Redis


def _key(jti: str) -> str:
    return f"jwt:deny:{jti}"


async def deny_jti(redis: Redis, jti: str, exp: int) -> None:
    ttl = int(exp - time.time()) + 60  # + leeway margin
    if ttl <= 0:
        return
    await redis.set(_key(jti), "1", ex=ttl)


async def is_jti_denied(redis: Redis, jti: str) -> bool:
    return bool(await redis.exists(_key(jti)))
