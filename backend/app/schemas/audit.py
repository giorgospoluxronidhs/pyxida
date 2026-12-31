from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from app.core.enums import Role, Severity
from app.schemas.common import APIModel


class AuditEventOut(APIModel):
    id: int
    ts: datetime
    user_id: uuid.UUID | None
    username: str | None
    role: Role | None
    event_type: str
    severity: Severity
    ip: str | None
    endpoint: str | None
    request_id: uuid.UUID | None
    metadata: dict[str, Any]
    prev_hash: str
    hash: str


class ChainVerificationOut(APIModel):
    valid: bool
    checked: int
    first_invalid_id: int | None
    reason: Literal["hash_mismatch", "prev_hash_mismatch"] | None
    head_id: int | None
    head_hash: str | None
    verified_at: datetime


ChainVerification = ChainVerificationOut
