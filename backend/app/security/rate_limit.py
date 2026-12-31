"""Redis sliding-window rate limiter (ZSET updated in a MULTI pipeline).

Keys (DESIGN.md §6.6): ``rl:chat:{uid}:m`` (60 s ZSET), ``rl:chat:{uid}:d:{yyyymmdd}``
(INCR, TTL 1 day), ``rl:upload:{uid}:h`` (1 h ZSET), ``rl:login:ip:{ip}``.
"""
from __future__ import annotations

import logging
import math
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings
from app.core.errors import UpstreamUnavailableError

logger = logging.getLogger("app.rate_limit")


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_s: int
    window_s: int
    degraded: bool = False  # Redis unavailable and REDIS_FAIL_OPEN=true

    def headers(self) -> dict[str, str]:
        h = {"X-RateLimit-Limit": str(self.limit), "X-RateLimit-Remaining": str(max(0, self.remaining))}
        if not self.allowed:
            h["Retry-After"] = str(max(1, self.retry_after_s))
        return h


class RateLimiter:
    def __init__(self, redis: Redis, settings: Settings) -> None:
        self._redis = redis
        self._settings = settings

    def _degraded(self, limit: int, window_s: int) -> RateLimitResult:
        if self._settings.redis_fail_open:
            logger.warning("rate limiter degraded: redis unavailable, failing open")
            return RateLimitResult(True, limit, limit, 0, window_s, degraded=True)
        raise UpstreamUnavailableError()

    async def hit(self, key: str, *, limit: int, window_s: int) -> RateLimitResult:
        """Record one event in a sliding window; rejected events are not counted."""
        now = time.time()
        member = f"{now:.6f}:{secrets.token_hex(4)}"
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.zremrangebyscore(key, 0, now - window_s)
                pipe.zadd(key, {member: now})
                pipe.zcard(key)
                pipe.zrange(key, 0, 0, withscores=True)
                pipe.expire(key, window_s + 1)
                res = await pipe.execute()
            count = int(res[2])
            if count > limit:
                await self._redis.zrem(key, member)
                oldest = res[3][0][1] if res[3] else now
                retry = max(1, math.ceil(oldest + window_s - now))
                return RateLimitResult(False, limit, 0, retry, window_s)
            return RateLimitResult(True, limit, limit - count, 0, window_s)
        except RedisError:
            return self._degraded(limit, window_s)

    async def peek(self, key: str, *, limit: int, window_s: int) -> RateLimitResult:
        """Count events in the window without recording a new one."""
        now = time.time()
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.zremrangebyscore(key, 0, now - window_s)
                pipe.zcard(key)
                pipe.zrange(key, 0, 0, withscores=True)
                res = await pipe.execute()
            count = int(res[1])
            if count >= limit:
                oldest = res[2][0][1] if res[2] else now
                return RateLimitResult(False, limit, 0, max(1, math.ceil(oldest + window_s - now)), window_s)
            return RateLimitResult(True, limit, limit - count, 0, window_s)
        except RedisError:
            return self._degraded(limit, window_s)

    async def record(self, key: str, *, window_s: int) -> None:
        now = time.time()
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.zadd(key, {f"{now:.6f}:{secrets.token_hex(4)}": now})
                pipe.expire(key, window_s + 1)
                await pipe.execute()
        except RedisError:
            if not self._settings.redis_fail_open:
                raise UpstreamUnavailableError() from None

    async def check_chat(self, user_id: UUID) -> tuple[RateLimitResult, float]:
        """Per-user minute window + daily quota. Returns (result, latency_ms)."""
        t0 = time.perf_counter()
        s = self._settings
        minute = await self.hit(f"rl:chat:{user_id}:m", limit=s.rate_limit_chat_per_minute, window_s=60)
        if not minute.allowed or minute.degraded:
            return minute, (time.perf_counter() - t0) * 1000.0
        now = datetime.now(UTC)
        day_key = f"rl:chat:{user_id}:d:{now:%Y%m%d}"
        limit = s.rate_limit_chat_per_day
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.incr(day_key)
                pipe.expire(day_key, 86400 + 60)
                res = await pipe.execute()
            used = int(res[0])
            if used > limit:
                await self._redis.decr(day_key)
                midnight = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
                result = RateLimitResult(False, limit, 0, max(1, int((midnight - now).total_seconds())), 86400)
            else:
                remaining = min(minute.remaining, limit - used)
                result = RateLimitResult(True, minute.limit, remaining, 0, 60)
        except RedisError:
            result = self._degraded(limit, 86400)
        return result, (time.perf_counter() - t0) * 1000.0

    async def check_upload(self, user_id: UUID) -> RateLimitResult:
        return await self.hit(
            f"rl:upload:{user_id}:h", limit=self._settings.rate_limit_upload_per_hour, window_s=3600
        )
