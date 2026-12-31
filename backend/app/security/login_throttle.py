"""Login throttling: per-IP failure window in Redis + per-account lockout in the DB."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.core.config import Settings
from app.models.user import User
from app.security.rate_limit import RateLimiter, RateLimitResult


def _ip_key(ip: str | None) -> str:
    return f"rl:login:ip:{ip or 'unknown'}"


class LoginThrottle:
    def __init__(self, limiter: RateLimiter, settings: Settings) -> None:
        self._limiter = limiter
        self._settings = settings

    async def check_ip(self, ip: str | None) -> RateLimitResult:
        return await self._limiter.peek(
            _ip_key(ip), limit=self._settings.login_ip_max_attempts, window_s=self._settings.login_ip_window_s
        )

    async def record_ip_failure(self, ip: str | None) -> None:
        await self._limiter.record(_ip_key(ip), window_s=self._settings.login_ip_window_s)

    # ── Account lockout (DB state on the User row) ─────────────────────────
    @staticmethod
    def is_locked(user: User, now: datetime | None = None) -> bool:
        now = now or datetime.now(UTC)
        return user.locked_until is not None and user.locked_until > now

    @staticmethod
    def lock_remaining_s(user: User, now: datetime | None = None) -> int:
        now = now or datetime.now(UTC)
        if user.locked_until is None:
            return 0
        return max(1, int((user.locked_until - now).total_seconds()))

    def register_failure(self, user: User, now: datetime | None = None) -> bool:
        """Increment the failure counter; return True if the account just became locked."""
        now = now or datetime.now(UTC)
        if user.locked_until is not None and user.locked_until <= now:
            user.locked_until = None
            user.failed_login_count = 0
        user.failed_login_count = (user.failed_login_count or 0) + 1
        if user.failed_login_count >= self._settings.login_max_failures:
            user.locked_until = now + timedelta(seconds=self._settings.login_lockout_s)
            user.failed_login_count = 0
            return True
        return False

    @staticmethod
    def register_success(user: User, now: datetime | None = None) -> None:
        user.failed_login_count = 0
        user.locked_until = None
        user.last_login_at = now or datetime.now(UTC)
