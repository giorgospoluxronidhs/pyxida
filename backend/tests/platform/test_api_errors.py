"""Envelope, headers and validation behaviour (no database needed)."""
from fastapi import APIRouter


async def test_unknown_route_envelope(harness):
    r = await harness.client.get("/api/v1/does-not-exist")
    assert r.status_code == 404
    body = r.json()
    assert body["error"]["code"] == "not_found" and body["error"]["request_id"] == r.headers["x-request-id"]
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"


async def test_method_not_allowed(harness):
    r = await harness.client.delete("/api/v1/health/live")
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"


async def test_live_and_request_id_server_generated(harness):
    r = await harness.client.get("/api/v1/health/live", headers={"X-Request-ID": "attacker-chosen"})
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert r.headers["x-request-id"] != "attacker-chosen" and len(r.headers["x-request-id"]) == 36


async def test_validation_strips_input(harness):
    secret = "hunter2-very-secret-password"
    r = await harness.client.post("/api/v1/auth/login", json={"username": "", "password": secret, "extra": 1})
    assert r.status_code == 422
    body = r.json()
    assert body["error"]["code"] == "validation_error"
    assert secret not in r.text
    for d in body["error"]["details"]:
        assert set(d) == {"loc", "msg", "type"}


async def test_missing_bearer(harness):
    r = await harness.client.get("/api/v1/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "not_authenticated"
    r = await harness.client.get("/api/v1/auth/me", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_invalid"


async def test_unhandled_exception_is_500_envelope(harness):
    router = APIRouter()

    @router.get("/api/v1/boom")
    async def boom():
        raise RuntimeError("secret stack detail")

    harness.app.include_router(router)
    r = await harness.client.get("/api/v1/boom")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "internal_error" and "secret stack detail" not in r.text
    assert r.headers["x-request-id"] and r.headers["cache-control"] == "no-store"


async def test_docs_disabled_by_default(harness):
    assert (await harness.client.get("/api/docs")).status_code == 404
    assert (await harness.client.get("/api/openapi.json")).status_code == 404


async def test_ready_degraded_without_db(harness):
    harness.engines.healthy = False
    r = await harness.client.get("/api/v1/health/ready")
    assert r.status_code == 503
    body = r.json()
    assert body["status"] == "degraded" and body["checks"]["qdrant"] == "fail" and body["version"] == "1.0.0"


def test_route_template():
    from app.core.request_context import template_for

    assert template_for("/api/v1/conversations/abc/messages", "/conversations/{conversation_id}/messages") == \
        "/api/v1/conversations/{conversation_id}/messages"
    assert template_for("/api/v1/chat", "/chat") == "/api/v1/chat"
    assert template_for("/x", None) == "<unmatched>"
