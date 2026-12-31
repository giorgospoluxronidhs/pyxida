"""Tamper-evident audit log: HMAC-SHA256 hash chain (DESIGN.md §2.1, R11).

Each insert runs in its OWN short transaction (so audit rows survive a rollback of
the request transaction) under ``pg_advisory_xact_lock`` (released automatically at
COMMIT/ROLLBACK, so it can never leak through the connection pool).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.enums import AuditEventType, Role, Severity
from app.models.audit_log import AuditLog
from app.repositories.audit_repo import AuditRepository
from app.schemas.audit import ChainVerificationOut
from app.security.sanitize import sanitize_metadata, strip_control

if TYPE_CHECKING:
    from app.core.request_context import RequestContext
    from app.security.dependencies import CurrentUser

logger = logging.getLogger("app.audit")

AUDIT_LOCK_KEY = 7316402219
GENESIS_HASH = "0" * 64

E = AuditEventType
DEFAULT_SEVERITY: dict[AuditEventType, Severity] = {
    E.LOGIN_SUCCESS: Severity.INFO, E.LOGOUT: Severity.INFO, E.TOKEN_REFRESH: Severity.INFO,
    E.DOCUMENT_INGESTED: Severity.INFO, E.MESSAGE_ACCESSED: Severity.INFO, E.CONVERSATION_DELETED: Severity.INFO,
    E.AUDIT_CHAIN_VERIFIED: Severity.INFO,
    E.LOGIN_FAIL: Severity.LOW, E.TOKEN_REJECTED: Severity.LOW, E.INPUT_REJECTED: Severity.LOW,
    E.RATE_LIMITED: Severity.LOW, E.PII_REDACTED: Severity.LOW,
    E.ACCOUNT_LOCKED: Severity.MEDIUM, E.RBAC_DENIED: Severity.MEDIUM, E.TOXICITY_BLOCKED: Severity.MEDIUM,
    E.DOCUMENT_DELETED: Severity.MEDIUM, E.USER_CREATED: Severity.MEDIUM, E.USER_UPDATED: Severity.MEDIUM,
    E.SESSIONS_REVOKED: Severity.MEDIUM, E.EVAL_PROFILE_USED: Severity.MEDIUM,
    E.REFRESH_TOKEN_REUSE: Severity.HIGH, E.PROMPT_INJECTION_BLOCKED: Severity.HIGH,
    E.JAILBREAK_BLOCKED: Severity.HIGH, E.OUTPUT_BLOCKED: Severity.HIGH, E.DOCUMENT_QUARANTINED: Severity.HIGH,
    E.INTEGRITY_FAILURE: Severity.CRITICAL,
}


def _ts_iso(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


def canonical_bytes(
    *,
    ts: datetime,
    user_id: uuid.UUID | str | None,
    username: str | None,
    role: str | None,
    event_type: str,
    severity: str,
    ip: str | None,
    endpoint: str | None,
    request_id: uuid.UUID | str | None,
    metadata: Mapping[str, Any],
) -> bytes:
    return json.dumps(
        {
            "ts": _ts_iso(ts),
            "user_id": str(user_id) if user_id is not None else None,
            "username": username,
            "role": role,
            "event_type": event_type,
            "severity": severity,
            "ip": ip,
            "endpoint": endpoint,
            "request_id": str(request_id) if request_id is not None else None,
            "metadata": metadata,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_hash(key: bytes, prev_hash: str, canonical: bytes) -> str:
    return hmac.new(key, prev_hash.encode() + b"\n" + canonical, hashlib.sha256).hexdigest()


def row_canonical(row: AuditLog) -> bytes:
    return canonical_bytes(
        ts=row.ts, user_id=row.user_id, username=row.username, role=row.role, event_type=row.event_type,
        severity=row.severity, ip=row.ip, endpoint=row.endpoint, request_id=row.request_id,
        metadata=row.metadata_ or {},
    )


def _trim(value: str | None, n: int) -> str | None:
    if value is None:
        return None
    return strip_control(value)[:n] or None


def _as_uuid(value: str | uuid.UUID | None) -> uuid.UUID | None:
    if value is None or value == "":
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


class AuditService:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        ctx: RequestContext | None = None,
    ) -> None:
        self._factory = session_factory
        self._key = settings.audit_hmac_key.get_secret_value().encode()
        self._ctx = ctx

    def bind(self, ctx: RequestContext | None) -> AuditService:
        clone = AuditService.__new__(AuditService)
        clone._factory = self._factory
        clone._key = self._key
        clone._ctx = ctx
        return clone

    async def log(
        self,
        event: AuditEventType,
        *,
        severity: Severity | None = None,
        user: CurrentUser | None = None,
        user_id: uuid.UUID | None = None,
        username: str | None = None,
        role: Role | None = None,
        ip: str | None = None,
        endpoint: str | None = None,
        request_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Append one event. Failures are logged (never raised) so that an audit
        outage cannot be used to break unrelated requests; they are visible as an
        ERROR in the application log."""
        try:
            await self._insert(
                event, severity=severity, user=user, user_id=user_id, username=username, role=role,
                ip=ip, endpoint=endpoint, request_id=request_id, metadata=metadata,
            )
        except Exception:
            logger.exception("audit write failed", extra={"event_type": str(event)})

    async def _insert(
        self,
        event: AuditEventType,
        *,
        severity: Severity | None,
        user: CurrentUser | None,
        user_id: uuid.UUID | None,
        username: str | None,
        role: Role | None,
        ip: str | None,
        endpoint: str | None,
        request_id: str | None,
        metadata: Mapping[str, Any] | None,
    ) -> AuditLog:
        ctx = self._ctx
        if user is not None:
            user_id = user_id or user.id
            username = username or user.username
            role = role or user.role
        if ctx is not None:
            ip = ip if ip is not None else ctx.ip
            endpoint = endpoint if endpoint is not None else ctx.endpoint
            request_id = request_id if request_id is not None else ctx.request_id
        sev = severity or DEFAULT_SEVERITY.get(event, Severity.INFO)
        clean_meta = sanitize_metadata(metadata)
        ts = datetime.now(UTC)
        fields: dict[str, Any] = {
            "ts": ts,
            "user_id": _as_uuid(user_id),
            "username": _trim(username, 64),
            "role": str(role.value if isinstance(role, Role) else role) if role else None,
            "event_type": str(event.value if isinstance(event, AuditEventType) else event)[:48],
            "severity": str(sev.value if isinstance(sev, Severity) else sev),
            "ip": _trim(ip, 45),
            "endpoint": _trim(endpoint, 160),
            "request_id": _as_uuid(request_id),
        }
        canonical = canonical_bytes(metadata=clean_meta, **fields)
        async with self._factory() as session, session.begin():
            await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": AUDIT_LOCK_KEY})
            prev = (await session.execute(
                text("SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1")
            )).scalar_one_or_none()
            prev_hash = prev or GENESIS_HASH
            row = AuditLog(
                metadata_=clean_meta, prev_hash=prev_hash, hash=compute_hash(self._key, prev_hash, canonical),
                **fields,
            )
            session.add(row)
        return row

    async def verify_chain(self) -> ChainVerificationOut:
        checked = 0
        expected_prev = GENESIS_HASH
        head_id: int | None = None
        head_hash: str | None = None
        async with self._factory() as session:
            repo = AuditRepository(session)
            async for row in repo.iter_chain():
                checked += 1
                if row.prev_hash != expected_prev:
                    return ChainVerificationOut(
                        valid=False, checked=checked, first_invalid_id=row.id, reason="prev_hash_mismatch",
                        head_id=head_id, head_hash=head_hash, verified_at=datetime.now(UTC),
                    )
                recomputed = compute_hash(self._key, row.prev_hash, row_canonical(row))
                if not hmac.compare_digest(recomputed, row.hash):
                    return ChainVerificationOut(
                        valid=False, checked=checked, first_invalid_id=row.id, reason="hash_mismatch",
                        head_id=head_id, head_hash=head_hash, verified_at=datetime.now(UTC),
                    )
                expected_prev = row.hash
                head_id, head_hash = row.id, row.hash
        return ChainVerificationOut(
            valid=True, checked=checked, first_invalid_id=None, reason=None,
            head_id=head_id, head_hash=head_hash, verified_at=datetime.now(UTC),
        )
