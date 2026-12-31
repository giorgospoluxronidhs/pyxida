"""Authentication / authorization dependencies with per-sub-stage timings.

``get_current_user`` records the ``auth_rbac`` sub-stages ``jwt_verify``,
``revocation_check`` and ``user_state_check``; ``require_permission`` adds
``permission_check``. The ChatService adds ``ownership_check``.
Role, active flag and token version are re-checked against the DB on every request
(R9): the JWT role claim is informational only.
"""
from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from time import perf_counter

from fastapi import Depends, Request
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.contracts import StageResult
from app.core.config import Settings
from app.core.enums import AuditEventType, Role, Severity, StageStatus
from app.core.errors import (
    NotAuthenticatedError,
    PermissionDeniedError,
    TokenExpiredError,
    TokenInvalidError,
    TokenRevokedError,
    UpstreamUnavailableError,
)
from app.core.request_context import RequestContext, build_request_context
from app.db.session import get_session
from app.repositories.user_repo import UserRepository
from app.security.denylist import is_jti_denied
from app.security.jwt_tokens import AccessTokenExpired, AccessTokenInvalid, decode_access_token
from app.security.rbac import Permission, has_permission


@dataclass(frozen=True, slots=True)
class CurrentUser:
    id: uuid.UUID
    username: str
    role: Role
    display_name: str
    jti: str
    token_exp: int


def _ms(t0: float) -> float:
    return (perf_counter() - t0) * 1000.0


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _redis(request: Request) -> Redis:
    return request.app.state.redis


def _audit(request: Request, ctx: RequestContext):  # -> AuditService (import cycle avoided)
    return request.app.state.audit.bind(ctx)


def extract_bearer(request: Request) -> str | None:
    header = request.headers.get("authorization")
    if not header:
        return None
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


async def get_current_user(request: Request, session: AsyncSession = Depends(get_session)) -> CurrentUser:
    settings = _settings(request)
    ctx = build_request_context(request)
    results = ctx.auth_results
    results.clear()

    token = extract_bearer(request)
    if token is None:
        raise NotAuthenticatedError()

    # jwt_verify
    t0 = perf_counter()
    try:
        claims = decode_access_token(token, settings)
    except AccessTokenExpired:
        results.append(StageResult("jwt_verify", StageStatus.BLOCK, _ms(t0), reason="expired"))
        raise TokenExpiredError() from None
    except AccessTokenInvalid as exc:
        results.append(StageResult("jwt_verify", StageStatus.BLOCK, _ms(t0), reason=exc.reason))
        await _audit(request, ctx).log(AuditEventType.TOKEN_REJECTED, metadata={"reason": exc.reason})
        raise TokenInvalidError() from None
    results.append(StageResult("jwt_verify", StageStatus.PASS, _ms(t0)))

    # revocation_check
    t0 = perf_counter()
    try:
        denied = await is_jti_denied(_redis(request), claims.jti)
        status = StageStatus.PASS
    except RedisError:
        if not settings.redis_fail_open:
            raise UpstreamUnavailableError() from None
        denied, status = False, StageStatus.ERROR
    if denied:
        results.append(StageResult("revocation_check", StageStatus.BLOCK, _ms(t0), reason="revoked"))
        await _audit(request, ctx).log(
            AuditEventType.TOKEN_REJECTED, user_id=claims.sub, metadata={"reason": "revoked"}
        )
        raise TokenRevokedError()
    results.append(StageResult("revocation_check", status, _ms(t0)))

    # user_state_check
    t0 = perf_counter()
    user = await UserRepository(session).get(claims.sub)
    reason: str | None = None
    if user is None:
        reason = "unknown_user"
    elif not user.is_active:
        reason = "inactive"
    elif user.token_version != claims.ver:
        reason = "token_version"
    if reason is not None:
        results.append(StageResult("user_state_check", StageStatus.BLOCK, _ms(t0), reason=reason))
        await _audit(request, ctx).log(
            AuditEventType.TOKEN_REJECTED,
            user_id=claims.sub,
            username=user.username if user else None,
            metadata={"reason": reason},
        )
        raise TokenInvalidError()
    assert user is not None
    results.append(StageResult("user_state_check", StageStatus.PASS, _ms(t0)))
    current = CurrentUser(
        id=user.id, username=user.username, role=Role(user.role), display_name=user.display_name,
        jti=claims.jti, token_exp=claims.exp,
    )
    # End the read-only transaction so the pooled connection goes back to the pool now, not at the end of the
    # request. Otherwise every in-flight request pins a connection while it also needs short-lived extra ones
    # (audit chain, metrics), and a burst larger than the pool deadlocks until pool_timeout (found by the
    # RL-XX-002 burst scenario). CurrentUser is a plain copy, so nothing is expired by this.
    await session.commit()
    request.state.current_user = current
    return current


def require_permission(*perms: Permission) -> Callable[..., Awaitable[CurrentUser]]:
    """Dependency factory: authenticate, then check the RBAC matrix.

    Records ``authz_counters`` (allowed/denied per hour, role and route) and audits
    ``rbac_denied`` (reason=role, severity medium) on denial.
    """

    async def _dep(request: Request, user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        ctx = build_request_context(request)
        t0 = perf_counter()
        allowed = has_permission(user.role, *perms)
        elapsed = _ms(t0)
        recorder = request.app.state.metrics_recorder
        await recorder.record_authz(role=user.role.value, route=ctx.endpoint, allowed=allowed)
        if not allowed:
            ctx.auth_results.append(StageResult("permission_check", StageStatus.BLOCK, elapsed, reason="role"))
            await _audit(request, ctx).log(
                AuditEventType.RBAC_DENIED,
                severity=Severity.MEDIUM,
                user=user,
                metadata={"reason": "role", "permissions": [p.value for p in perms]},
            )
            raise PermissionDeniedError()
        ctx.auth_results.append(StageResult("permission_check", StageStatus.PASS, elapsed))
        return user

    _dep.__name__ = "require_" + "_".join(p.name.lower() for p in perms)
    return _dep
