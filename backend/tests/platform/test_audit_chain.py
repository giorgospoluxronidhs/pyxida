import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.enums import AuditEventType, Severity
from app.security.sanitize import safe_preview, sanitize_metadata
from app.services.audit_service import GENESIS_HASH, AuditService, canonical_bytes, compute_hash


def _canon(**over):
    base = dict(ts=datetime(2026, 12, 10, 19, 0, 0, 123456, tzinfo=UTC), user_id=None, username="u", role="student",
                event_type="login_success", severity="info", ip="10.0.0.1", endpoint="POST /api/v1/auth/login",
                request_id=None, metadata={"b": 1, "a": "x"})
    base.update(over)
    return canonical_bytes(**base)


def test_canonicalization_is_deterministic():
    c = _canon()
    d = json.loads(c)
    assert d["ts"] == "2026-12-10T19:00:00.123456+00:00"
    assert c.index(b'"a"') < c.index(b'"b"')  # sort_keys
    assert b" " not in c.replace(b"POST /api", b"")  # compact separators
    other_tz = datetime(2026, 12, 10, 21, 0, 0, 123456, tzinfo=timezone(timedelta(hours=2)))
    assert _canon(ts=other_tz) == c
    assert _canon(metadata={"a": "x", "b": 1}) == c


def test_hash_formula():
    key = b"k" * 32
    c = _canon()
    expected = hmac.new(key, GENESIS_HASH.encode() + b"\n" + c, hashlib.sha256).hexdigest()
    assert compute_hash(key, GENESIS_HASH, c) == expected
    assert compute_hash(key, GENESIS_HASH, _canon(severity="high")) != expected


def test_metadata_sanitizer():
    meta = {
        "password": "x", "refresh_token": "y", "Authorization": "z", "api_key": "k", "canary": "c", "cookie": "c",
        "text": "a\x00b\x07c" + "d" * 400, "score": 0.123456789, "n": 3, "ok": True, "none": None,
        "deep": {"l2": {"l3": {"l4": 1}}}, "obj": object(), "nan": float("nan"),
    }
    out = sanitize_metadata(meta)
    for k in ("password", "refresh_token", "Authorization", "api_key", "canary", "cookie"):
        assert k not in out
    assert out["text"].startswith("abcd") and len(out["text"]) == 256
    assert out["score"] == 0.1235 and out["n"] == 3 and out["ok"] is True and out["none"] is None
    assert out["deep"] == {"l2": {"l3": None}}
    assert isinstance(out["obj"], str) and out["nan"] is None


def test_safe_preview():
    assert safe_preview("a\x00b‮ c\n" + "x" * 300).startswith("ab c x")
    assert len(safe_preview("y" * 500)) == 120


# ── integration: real Postgres chain, trigger, tamper detection ───────────
@pytest.mark.integration
async def test_chain_insert_verify_and_tamper(db_harness):
    audit: AuditService = db_harness.state.audit
    base = (await audit.verify_chain()).checked
    for i in range(5):
        await audit.log(AuditEventType.LOGIN_FAIL, username=f"user{i}", ip="10.1.1.1",
                        request_id=str(uuid.uuid4()), metadata={"reason": "bad_password", "score": 0.5, "i": i})
    res = await audit.verify_chain()
    assert res.valid and res.checked == base + 5 and res.head_hash and res.first_invalid_id is None

    factory = db_harness.state.session_factory
    async with factory() as s:
        with pytest.raises(DBAPIError, match="append-only"):
            await s.execute(text("UPDATE audit_logs SET severity='critical'"))
        await s.rollback()
        with pytest.raises(DBAPIError, match="append-only"):
            await s.execute(text("DELETE FROM audit_logs"))
        await s.rollback()
        with pytest.raises(DBAPIError, match="append-only"):
            await s.execute(text("TRUNCATE audit_logs"))
        await s.rollback()
        target = (await s.execute(text("SELECT id FROM audit_logs ORDER BY id OFFSET :o LIMIT 1"),
                                  {"o": base + 2})).scalar_one()
        # Simulate a privileged attacker bypassing the trigger.
        await s.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER USER"))
        await s.execute(text("UPDATE audit_logs SET metadata = '{\"reason\":\"ok\"}' WHERE id = :i"), {"i": target})
        await s.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER USER"))
        await s.commit()
    res = await audit.verify_chain()
    assert not res.valid and res.first_invalid_id == target and res.reason == "hash_mismatch"


@pytest.mark.integration
async def test_chain_survives_concurrent_writers(db_harness):
    import asyncio

    audit: AuditService = db_harness.state.audit
    await asyncio.gather(*[audit.log(AuditEventType.RATE_LIMITED, severity=Severity.LOW, metadata={"i": i})
                           for i in range(20)])
    assert (await audit.verify_chain()).valid
