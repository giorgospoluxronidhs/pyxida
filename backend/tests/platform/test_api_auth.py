import pytest
from sqlalchemy import select

from app.models.audit_log import AuditLog
from tests.platform.conftest import DEMO_PASSWORDS, bearer, login

pytestmark = pytest.mark.integration
A = "/api/v1/auth"


async def audit_types(h):
    async with h.state.session_factory() as s:
        return [r.event_type for r in (await s.execute(select(AuditLog).order_by(AuditLog.id))).scalars()]


def set_cookie_headers(r):
    return [v for k, v in r.headers.multi_items() if k.lower() == "set-cookie"]


async def test_login_sets_hardened_cookies(db_harness):
    c = db_harness.client
    r = await c.post(f"{A}/login", json={"username": "Maria.Student", "password": DEMO_PASSWORDS["maria.student"]})
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer" and body["expires_in"] == 900
    assert set(body["user"]) == {"id", "username", "display_name", "role", "is_active", "created_at", "last_login_at"}
    cookies = set_cookie_headers(r)
    refresh = next(x for x in cookies if x.startswith("sa_refresh="))
    csrf = next(x for x in cookies if x.startswith("sa_csrf="))
    for frag in ("HttpOnly", "Secure", "SameSite=strict", "Path=/api/v1/auth", "Max-Age=604800"):
        assert frag.lower() in refresh.lower()
    assert "httponly" not in csrf.lower() and "path=/" in csrf.lower() and "max-age=604800" in csrf.lower()
    assert "login_success" in await audit_types(db_harness)


async def test_generic_failures_and_lockout(db_harness):
    c = db_harness.client
    r1 = await c.post(f"{A}/login", json={"username": "nobody", "password": "whatever-123"})
    r2 = await c.post(f"{A}/login", json={"username": "maria.student", "password": "wrong-password"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["error"]["message"] == r2.json()["error"]["message"]
    assert r1.json()["error"]["code"] == "invalid_credentials"
    for _ in range(4):
        await c.post(f"{A}/login", json={"username": "maria.student", "password": "wrong-password"})
    r = await c.post(f"{A}/login", json={"username": "maria.student", "password": DEMO_PASSWORDS["maria.student"]})
    assert r.status_code == 429 and r.json()["error"]["code"] == "too_many_attempts" and "retry-after" in r.headers
    types = await audit_types(db_harness)
    assert "account_locked" in types and types.count("login_fail") >= 6
    async with db_harness.state.session_factory() as s:
        unknown = (await s.execute(select(AuditLog).where(AuditLog.event_type == "login_fail").order_by(AuditLog.id))).scalars().first()
        assert unknown.username is None and "username_sha256" in unknown.metadata_
    # admin unlock
    h = await bearer(c, "admin")
    users = (await c.get("/api/v1/admin/users?limit=100", headers=h)).json()["items"]
    maria = next(u for u in users if u["username"] == "maria.student")
    assert maria["locked_until"] is not None
    assert (await c.post(f"/api/v1/admin/users/{maria['id']}/unlock", headers=h)).status_code == 204
    await login(c, "maria.student")


async def test_origin_check_on_login(db_harness):
    r = await db_harness.client.post(f"{A}/login", headers={"Origin": "https://evil.example"},
                                     json={"username": "admin", "password": DEMO_PASSWORDS["admin"]})
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    r = await db_harness.client.post(f"{A}/login", headers={"Origin": "http://localhost:8080"},
                                     json={"username": "admin", "password": DEMO_PASSWORDS["admin"]})
    assert r.status_code == 200


async def test_me_and_logout_all(db_harness):
    c = db_harness.client
    h = await bearer(c, "nikos.student")
    me = await c.get(f"{A}/me", headers=h)
    assert me.status_code == 200 and me.json()["username"] == "nikos.student"
    assert (await c.post(f"{A}/logout-all", headers=h)).status_code == 204
    r = await c.get(f"{A}/me", headers=h)
    assert r.status_code == 401 and r.json()["error"]["code"] in ("token_revoked", "token_invalid")
    assert "sessions_revoked" in await audit_types(db_harness)


async def test_demo_accounts_gated(db_harness):
    r = await db_harness.client.get(f"{A}/demo-accounts")
    assert r.status_code == 200
    names = {a["username"] for a in r.json()}
    assert names == {"maria.student", "nikos.student", "eleni.staff", "admin"}
    db_harness.state.settings.__dict__["demo_mode"] = False
    try:
        r = await db_harness.client.get(f"{A}/demo-accounts")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    finally:
        db_harness.state.settings.__dict__["demo_mode"] = True


async def test_role_change_takes_effect_immediately(db_harness):
    c = db_harness.client
    staff = await bearer(c, "eleni.staff")
    assert (await c.get("/api/v1/documents", headers=staff)).status_code == 200
    admin = await bearer(c, "admin")
    users = (await c.get("/api/v1/admin/users?role=staff", headers=admin)).json()["items"]
    r = await c.patch(f"/api/v1/admin/users/{users[0]['id']}", headers=admin, json={"role": "student"})
    assert r.status_code == 200 and r.json()["role"] == "student"
    r = await c.get("/api/v1/documents", headers=staff)
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_invalid"


async def test_rbac_denials_counted_and_audited(db_harness):
    c = db_harness.client
    h = await bearer(c, "maria.student")
    for path in ("/api/v1/admin/users", "/api/v1/admin/metrics/summary", "/api/v1/admin/audit",
                 "/api/v1/documents", "/api/v1/documents/quarantine", "/api/v1/admin/config"):
        r = await c.get(path, headers=h)
        assert r.status_code == 403 and r.json()["error"]["code"] == "rbac_denied", path
    admin = await bearer(c, "admin")
    s = (await c.get("/api/v1/admin/metrics/summary?window=1h", headers=admin)).json()
    assert s["rbac"]["denied"] == 6 and s["rbac"]["denied_by_role"]["student"] == 6
    assert s["audit"]["by_event_type"]["rbac_denied"] == 6


async def test_admin_user_management(db_harness):
    c = db_harness.client
    h = await bearer(c, "admin")
    weak = await c.post("/api/v1/admin/users", headers=h, json={
        "username": "new.user", "password": "short", "display_name": "N", "role": "staff"})
    assert weak.status_code == 422 and "short" not in weak.text
    r = await c.post("/api/v1/admin/users", headers=h, json={
        "username": "new.user", "password": "a-long-enough-pass", "display_name": "N", "role": "staff",
        "email": "n@example.org"})
    assert r.status_code == 201 and r.json()["is_demo"] is False and r.json()["email"] == "n@example.org"
    dup = await c.post("/api/v1/admin/users", headers=h, json={
        "username": "NEW.user".lower(), "password": "a-long-enough-pass", "display_name": "N", "role": "staff"})
    assert dup.status_code == 409
    bad = await c.post("/api/v1/admin/users", headers=h, json={
        "username": "Bad User", "password": "a-long-enough-pass", "display_name": "N", "role": "staff"})
    assert bad.status_code == 422
    me = (await c.get("/api/v1/auth/me", headers=h)).json()
    r = await c.patch(f"/api/v1/admin/users/{me['id']}", headers=h, json={"role": "staff"})
    assert r.status_code == 409
    r = await c.post(f"/api/v1/admin/users/{me['id']}/revoke-sessions", headers=h)
    assert r.status_code == 204
    assert (await c.get("/api/v1/auth/me", headers=h)).status_code == 401
    types = await audit_types(db_harness)
    assert {"user_created", "sessions_revoked"} <= set(types)


async def test_audit_list_and_verify(db_harness):
    c = db_harness.client
    h = await bearer(c, "admin")
    r = await c.get("/api/v1/admin/audit?severity=info&limit=5", headers=h)
    assert r.status_code == 200
    page = r.json()
    assert page["limit"] == 5 and all(i["severity"] == "info" for i in page["items"])
    item = page["items"][0]
    assert set(item) == {"id", "ts", "user_id", "username", "role", "event_type", "severity", "ip", "endpoint",
                         "request_id", "metadata", "prev_hash", "hash"}
    assert item["endpoint"] == "POST /api/v1/auth/login" and item["ip"] == "10.0.0.7"
    v = (await c.get("/api/v1/admin/audit/verify", headers=h)).json()
    assert v["valid"] is True and v["checked"] >= 1 and v["head_hash"]
    assert (await c.get("/api/v1/admin/audit?severity=info,high", headers=h)).status_code == 422
