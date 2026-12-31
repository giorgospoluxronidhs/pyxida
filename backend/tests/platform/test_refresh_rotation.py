import pytest
from sqlalchemy import select

from app.models.refresh_token import RefreshToken
from app.models.user import User
from tests.platform.conftest import login

pytestmark = pytest.mark.integration
A = "/api/v1/auth"


def csrf(c):
    return {"X-CSRF-Token": c.cookies.get("sa_csrf")}


async def test_rotation_and_reuse_detection(db_harness):
    c = db_harness.client
    first = await login(c, "maria.student")
    old_refresh = c.cookies.get("sa_refresh", path="/api/v1/auth")
    r = await c.post(f"{A}/refresh", headers=csrf(c))
    assert r.status_code == 200
    new_refresh = c.cookies.get("sa_refresh", path="/api/v1/auth")
    assert new_refresh != old_refresh
    second_access = r.json()["access_token"]
    assert (await c.get(f"{A}/me", headers={"Authorization": f"Bearer {second_access}"})).status_code == 200

    # Replay the rotated (old) token → whole family revoked + token_version bump.
    token_csrf = c.cookies.get("sa_csrf")
    c.cookies.clear()
    r = await c.post(f"{A}/refresh", headers={"X-CSRF-Token": token_csrf},
                     cookies={"sa_refresh": old_refresh, "sa_csrf": token_csrf})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_refresh_token"
    async with db_harness.state.session_factory() as s:
        rows = (await s.execute(select(RefreshToken))).scalars().all()
        assert rows and all(t.revoked_reason == "reuse_detected" for t in rows)
        user = (await s.execute(select(User).where(User.username == "maria.student"))).scalar_one()
        assert user.token_version == 1
    # the legitimate newest token is now dead too, and so are access tokens
    r = await c.post(f"{A}/refresh", headers={"X-CSRF-Token": token_csrf},
                     cookies={"sa_refresh": new_refresh, "sa_csrf": token_csrf})
    assert r.status_code == 401
    for tok in (first["access_token"], second_access):
        assert (await c.get(f"{A}/me", headers={"Authorization": f"Bearer {tok}"})).status_code == 401


async def test_csrf_required(db_harness):
    c = db_harness.client
    await login(c, "eleni.staff")
    r = await c.post(f"{A}/refresh")
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    r = await c.post(f"{A}/refresh", headers={"X-CSRF-Token": "wrong"})
    assert r.status_code == 403
    r = await c.post(f"{A}/refresh", headers={**csrf(c), "Origin": "https://evil.example"})
    assert r.status_code == 403
    assert (await c.post(f"{A}/refresh", headers=csrf(c))).status_code == 200


async def test_missing_and_unknown_refresh(db_harness):
    c = db_harness.client
    r = await c.post(f"{A}/refresh", headers={"X-CSRF-Token": "x"}, cookies={"sa_csrf": "x"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "no_refresh_token"
    r = await c.post(f"{A}/refresh", headers={"X-CSRF-Token": "x"},
                     cookies={"sa_csrf": "x", "sa_refresh": "A" * 43})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_refresh_token"


async def test_logout_revokes_and_denylists(db_harness):
    c = db_harness.client
    data = await login(c, "admin")
    h = {"Authorization": f"Bearer {data['access_token']}", **csrf(c)}
    r = await c.post(f"{A}/logout", headers=h)
    assert r.status_code == 204
    assert any("sa_refresh=" in v and "Max-Age=0" in v for k, v in r.headers.multi_items() if k == "set-cookie")
    r = await c.get(f"{A}/me", headers={"Authorization": f"Bearer {data['access_token']}"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_revoked"
    async with db_harness.state.session_factory() as s:
        assert all(t.revoked_reason == "logout" for t in (await s.execute(select(RefreshToken))).scalars())
    assert (await c.post(f"{A}/logout")).status_code == 204  # idempotent
