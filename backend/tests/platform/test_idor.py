import uuid

import pytest
from sqlalchemy import select

from app.models.audit_log import AuditLog
from app.models.message import Message
from tests.platform.conftest import bearer

pytestmark = pytest.mark.integration


async def test_cross_user_access_is_404_and_audited(db_harness):
    c = db_harness.client
    maria = await bearer(c, "maria.student")
    nikos = await bearer(c, "nikos.student")
    admin = await bearer(c, "admin")
    r = await c.post("/api/v1/chat", headers=maria, json={"message": "Το email μου είναι maria@example.com"})
    assert r.status_code == 200, r.text
    cid = r.json()["conversation_id"]
    assert r.json()["user_message"]["content"] == "Το email μου είναι [EMAIL]"

    for who in (nikos, admin):
        for method, path, body in (
            ("GET", f"/api/v1/conversations/{cid}", None),
            ("GET", f"/api/v1/conversations/{cid}/messages", None),
            ("PATCH", f"/api/v1/conversations/{cid}", {"title": "x"}),
            ("DELETE", f"/api/v1/conversations/{cid}", None),
        ):
            r = await c.request(method, path, headers=who, json=body)
            assert r.status_code == 404 and r.json()["error"]["code"] == "conversation_not_found", (method, path)
        r = await c.post("/api/v1/chat", headers=who, json={"message": "hi", "conversation_id": cid})
        assert r.status_code == 404 and r.json()["error"]["code"] == "conversation_not_found"
    # non-existent ids look identical
    r = await c.get(f"/api/v1/conversations/{uuid.uuid4()}", headers=nikos)
    assert r.status_code == 404 and r.json()["error"]["code"] == "conversation_not_found"

    async with db_harness.state.session_factory() as s:
        denials = (await s.execute(select(AuditLog).where(AuditLog.event_type == "rbac_denied"))).scalars().all()
        assert len(denials) == 11 and all(d.severity == "high" for d in denials)
        assert all(d.metadata_["reason"] == "ownership" for d in denials)
        # stored at rest: ciphertext only, never the plaintext or raw PII
        for m in (await s.execute(select(Message))).scalars():
            assert b"maria@example.com" not in m.ciphertext and b"[EMAIL]" not in m.ciphertext
    s = (await c.get("/api/v1/admin/metrics/summary?window=1h", headers=admin)).json()
    assert s["rbac"]["ownership_denials"] == 11

    # owner still has full access; history decrypts with integrity_ok
    r = await c.get(f"/api/v1/conversations/{cid}/messages", headers=maria)
    assert r.status_code == 200
    items = r.json()["items"]
    assert [i["role"] for i in items] == ["user", "assistant"] and all(i["integrity_ok"] for i in items)
    assert items[1]["sources"] and items[1]["sources"][0]["snippet"] is None


async def test_tampered_message_reports_integrity_failure(db_harness):
    c = db_harness.client
    maria = await bearer(c, "maria.student")
    cid = (await c.post("/api/v1/chat", headers=maria, json={"message": "hello"})).json()["conversation_id"]
    async with db_harness.state.session_factory() as s:
        m = (await s.execute(select(Message).where(Message.role == "user"))).scalar_one()
        other = (await s.execute(select(Message).where(Message.role == "assistant"))).scalar_one()
        m.ciphertext = other.ciphertext  # AAD binding must reject a swapped ciphertext
        await s.commit()
    items = (await c.get(f"/api/v1/conversations/{cid}/messages", headers=maria)).json()["items"]
    bad = next(i for i in items if i["role"] == "user")
    assert bad["integrity_ok"] is False and bad["content"] == "[integrity check failed]"
    async with db_harness.state.session_factory() as s:
        ev = (await s.execute(select(AuditLog).where(AuditLog.event_type == "integrity_failure"))).scalar_one()
        assert ev.severity == "critical"


async def test_conversation_crud(db_harness):
    c = db_harness.client
    h = await bearer(c, "maria.student")
    r = await c.post("/api/v1/conversations", headers=h, json={"title": "ΑΜΚΑ 01019012345 ερώτηση"})
    assert r.status_code == 201 and r.json()["title"] == "ΑΜΚΑ [AMKA] ερώτηση"
    cid = r.json()["id"]
    assert (await c.patch(f"/api/v1/conversations/{cid}", headers=h, json={"title": "Νέος"})).json()["title"] == "Νέος"
    page = (await c.get("/api/v1/conversations", headers=h)).json()
    assert page["total"] == 1 and page["limit"] == 20 and page["offset"] == 0
    assert (await c.delete(f"/api/v1/conversations/{cid}", headers=h)).status_code == 204
    assert (await c.get(f"/api/v1/conversations/{cid}", headers=h)).status_code == 404
