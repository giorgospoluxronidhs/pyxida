"""Authentication flows: login, refresh rotation with reuse detection, logout, logout-all."""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.enums import AuditEventType, Role, Severity
from app.core.errors import (
    InvalidCredentialsError,
    InvalidRefreshTokenError,
    NoRefreshTokenError,
    TooManyAttemptsError,
)
from app.core.request_context import RequestContext
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.refresh_token_repo import RefreshTokenRepository
from app.repositories.user_repo import UserRepository
from app.schemas.auth import TokenResponse
from app.schemas.user import UserOut
from app.security import passwords
from app.security.csrf import issue_csrf_token
from app.security.denylist import deny_jti
from app.security.jwt_tokens import create_access_token, decode_access_token_ignoring_expiry
from app.security.login_throttle import LoginThrottle
from app.security.rate_limit import RateLimiter
from app.security.refresh_tokens import generate_refresh_token, hash_refresh_token, looks_like_refresh_token
from app.security.sanitize import sha256_hex
from app.services.audit_service import AuditService

logger = logging.getLogger("app.auth")


@dataclass(slots=True)
class IssuedSession:
    response: TokenResponse
    refresh_token: str
    csrf_token: str
    refresh_max_age: int


class AuthService:
    def __init__(
        self, session: AsyncSession, settings: Settings, redis: Redis, audit: AuditService, ctx: RequestContext
    ) -> None:
        self.session = session
        self.settings = settings
        self.redis = redis
        self.audit = audit
        self.ctx = ctx
        self.users = UserRepository(session)
        self.tokens = RefreshTokenRepository(session)
        self.throttle = LoginThrottle(RateLimiter(redis, settings), settings)

    # ── helpers ─────────────────────────────────────────────────────────────
    def _issue_access(self, user: User) -> TokenResponse:
        token, _jti, _exp = create_access_token(
            user_id=user.id, role=user.role, token_version=user.token_version, settings=self.settings
        )
        return TokenResponse(
            access_token=token, expires_in=self.settings.access_token_ttl_s, user=UserOut.model_validate(user)
        )

    def _new_refresh(
        self, user: User, *, family_id: uuid.UUID, family_issued_at: datetime, parent_id: uuid.UUID | None
    ) -> tuple[str, int]:
        now = datetime.now(UTC)
        raw = generate_refresh_token()
        family_deadline = family_issued_at + timedelta(seconds=self.settings.refresh_family_max_age_s)
        expires_at = min(now + timedelta(seconds=self.settings.refresh_token_ttl_s), family_deadline)
        self.tokens.add(RefreshToken(
            id=uuid.uuid4(), user_id=user.id, family_id=family_id, parent_id=parent_id,
            token_hash=hash_refresh_token(raw), issued_at=now, expires_at=expires_at,
            family_issued_at=family_issued_at, created_ip=self.ctx.ip,
            user_agent=(self.ctx.user_agent or None),
        ))
        return raw, max(1, int((expires_at - now).total_seconds()))

    # ── login ───────────────────────────────────────────────────────────────
    async def login(self, username: str, password: str) -> IssuedSession:
        ip_state = await self.throttle.check_ip(self.ctx.ip)
        if not ip_state.allowed:
            await self.audit.log(
                AuditEventType.LOGIN_FAIL,
                metadata={"reason": "ip_throttled", "username_sha256": sha256_hex(username.lower())},
            )
            raise TooManyAttemptsError(headers={"Retry-After": str(ip_state.retry_after_s)})

        user = await self.users.get_by_username(username)
        if user is None:
            await passwords.dummy_verify_async(password)
            await self.throttle.record_ip_failure(self.ctx.ip)
            # Unknown usernames are logged only as a hash (users often type passwords here).
            await self.audit.log(
                AuditEventType.LOGIN_FAIL,
                metadata={"reason": "unknown_user", "username_sha256": sha256_hex(username.lower())},
            )
            raise InvalidCredentialsError()

        # Lock the row so concurrent failures are counted exactly.
        user = await self.users.get_for_update(user.id)
        assert user is not None
        now = datetime.now(UTC)
        if self.throttle.is_locked(user, now):
            uid, uname, urole = user.id, user.username, Role(user.role)
            retry_after = self.throttle.lock_remaining_s(user, now)
            await passwords.dummy_verify_async(password)
            await self.session.rollback()
            await self.throttle.record_ip_failure(self.ctx.ip)
            await self.audit.log(
                AuditEventType.LOGIN_FAIL, user_id=uid, username=uname, role=urole, metadata={"reason": "locked"}
            )
            raise TooManyAttemptsError(headers={"Retry-After": str(retry_after)})

        ok = await passwords.verify_password_async(user.password_hash, password)
        if not ok or not user.is_active:
            reason = "bad_password" if not ok else "inactive"
            just_locked = self.throttle.register_failure(user, now) if not ok else False
            await self.session.commit()
            await self.throttle.record_ip_failure(self.ctx.ip)
            await self.audit.log(
                AuditEventType.LOGIN_FAIL, user_id=user.id, username=user.username, role=Role(user.role),
                metadata={"reason": reason},
            )
            if just_locked:
                await self.audit.log(
                    AuditEventType.ACCOUNT_LOCKED, user_id=user.id, username=user.username, role=Role(user.role),
                    metadata={"lockout_s": self.settings.login_lockout_s},
                )
            raise InvalidCredentialsError()

        self.throttle.register_success(user, now)
        if passwords.needs_rehash(user.password_hash):
            user.password_hash = await passwords.hash_password_async(password)
        raw, max_age = self._new_refresh(user, family_id=uuid.uuid4(), family_issued_at=now, parent_id=None)
        response = self._issue_access(user)
        await self.session.commit()
        await self.audit.log(
            AuditEventType.LOGIN_SUCCESS, user_id=user.id, username=user.username, role=Role(user.role)
        )
        return IssuedSession(response, raw, issue_csrf_token(), max_age)

    # ── refresh ─────────────────────────────────────────────────────────────
    async def refresh(self, raw_token: str | None) -> IssuedSession:
        if not raw_token:
            raise NoRefreshTokenError()
        if not looks_like_refresh_token(raw_token):
            raise InvalidRefreshTokenError()
        row = await self.tokens.get_by_hash_for_update(hash_refresh_token(raw_token))
        if row is None:
            raise InvalidRefreshTokenError()
        now = datetime.now(UTC)
        user = await self.users.get_for_update(row.user_id)
        if user is None:
            raise InvalidRefreshTokenError()

        if row.used_at is not None:
            # Reuse of an already-rotated token: assume theft. Revoke the whole family
            # and invalidate every outstanding access token of the user.
            await self.tokens.revoke_family(row.family_id, "reuse_detected")
            user.token_version += 1
            await self.session.commit()
            await self.audit.log(
                AuditEventType.REFRESH_TOKEN_REUSE, severity=Severity.HIGH, user_id=user.id,
                username=user.username, role=Role(user.role), metadata={"family_id": str(row.family_id)},
            )
            raise InvalidRefreshTokenError()
        if row.revoked_at is not None:
            raise InvalidRefreshTokenError()
        family_deadline = row.family_issued_at + timedelta(seconds=self.settings.refresh_family_max_age_s)
        if row.expires_at <= now or family_deadline <= now:
            row.revoked_at = now
            row.revoked_reason = "expired"
            await self.session.commit()
            raise InvalidRefreshTokenError()
        if not user.is_active:
            await self.tokens.revoke_family(row.family_id, "deactivated")
            await self.session.commit()
            raise InvalidRefreshTokenError()

        row.used_at = now
        raw, max_age = self._new_refresh(
            user, family_id=row.family_id, family_issued_at=row.family_issued_at, parent_id=row.id
        )
        response = self._issue_access(user)
        await self.session.commit()
        await self.audit.log(
            AuditEventType.TOKEN_REFRESH, user_id=user.id, username=user.username, role=Role(user.role)
        )
        return IssuedSession(response, raw, issue_csrf_token(), max_age)

    # ── logout ──────────────────────────────────────────────────────────────
    async def logout(self, raw_token: str | None, bearer: str | None) -> None:
        user_id: uuid.UUID | None = None
        username: str | None = None
        role: Role | None = None
        if raw_token and looks_like_refresh_token(raw_token):
            row = await self.tokens.get_by_hash_for_update(hash_refresh_token(raw_token))
            if row is not None:
                await self.tokens.revoke_family(row.family_id, "logout")
                user = await self.users.get(row.user_id)
                if user is not None:
                    user_id, username, role = user.id, user.username, Role(user.role)
        if bearer:
            claims = decode_access_token_ignoring_expiry(bearer, self.settings)
            if claims is not None:
                try:
                    await deny_jti(self.redis, claims.jti, claims.exp)
                except RedisError:
                    logger.warning("could not denylist access token on logout (redis unavailable)")
                user_id = user_id or claims.sub
        await self.session.commit()
        if user_id is not None:
            await self.audit.log(AuditEventType.LOGOUT, user_id=user_id, username=username, role=role)

    async def logout_all(self, user_id: uuid.UUID, jti: str, exp: int) -> None:
        user = await self.users.get_for_update(user_id)
        if user is None:
            return
        n = await self.tokens.revoke_all_for_user(user.id, "logout_all")
        user.token_version += 1
        await self.session.commit()
        try:
            await deny_jti(self.redis, jti, exp)
        except RedisError:
            logger.warning("could not denylist access token (redis unavailable); token_version bump still applies")
        await self.audit.log(
            AuditEventType.SESSIONS_REVOKED, user_id=user.id, username=user.username, role=Role(user.role),
            metadata={"scope": "self", "refresh_tokens_revoked": n},
        )
