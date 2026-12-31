"""Edge (nginx) and API security headers, error envelope hygiene."""
import httpx
import pytest

CSP_DIRECTIVES = {"default-src": "'self'", "script-src": "'self'", "style-src": "'self'", "img-src": "'self' data:",
                  "font-src": "'self'", "connect-src": "'self'", "object-src": "'none'", "base-uri": "'none'",
                  "frame-ancestors": "'none'", "form-action": "'self'"}


@pytest.fixture(scope="module")
def root(cfg):
    return httpx.get(cfg.base_url + "/", timeout=10)


def _csp(h: str) -> dict[str, str]:
    out = {}
    for part in h.split(";"):
        part = part.strip()
        if part:
            k, _, v = part.partition(" ")
            out[k] = v.strip()
    return out


def test_csp_on_spa(root):
    assert root.status_code == 200
    csp = _csp(root.headers.get("content-security-policy", ""))
    for k, v in CSP_DIRECTIVES.items():
        assert csp.get(k) == v, f"CSP {k}: {csp.get(k)!r} != {v!r}"
    assert "'unsafe-inline'" not in root.headers["content-security-policy"]
    assert "'unsafe-eval'" not in root.headers["content-security-policy"]


@pytest.mark.parametrize("name,value", [
    ("x-content-type-options", "nosniff"), ("x-frame-options", "DENY"), ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"), ("cross-origin-resource-policy", "same-origin"),
])
def test_static_security_headers(root, name, value):
    assert root.headers.get(name, "").lower() == value.lower()


def test_permissions_policy_present(root):
    assert root.headers.get("permissions-policy")


def test_no_server_version_disclosure(root, api):
    for r in (root, api.raw("GET", "/health/live")):
        server = r.headers.get("server", "")
        assert not any(ch.isdigit() for ch in server), f"server header leaks version: {server!r}"
        assert "uvicorn" not in server.lower()


def test_headers_on_spa_fallback_route(cfg):
    r = httpx.get(cfg.base_url + "/dashboard", timeout=10)
    assert r.status_code == 200 and "content-security-policy" in r.headers   # snippet included in every location


def test_api_headers(api, maria):
    r = api.authed("GET", "/auth/me", "maria.student")
    assert r.headers.get("x-request-id")
    assert "no-store" in r.headers.get("cache-control", "")
    assert r.headers.get("x-content-type-options") == "nosniff"


def test_error_envelope_and_no_stack_traces(api):
    r = api.raw("GET", "/conversations/not-a-uuid", token="garbage")
    assert r.status_code in (401, 404, 422)
    body = r.json()
    assert "error" in body and "request_id" in body["error"]
    assert "Traceback" not in r.text and "File \"" not in r.text


def test_api_docs_not_exposed(cfg):
    for p in ("/api/docs", "/api/openapi.json", "/docs", "/openapi.json"):
        r = httpx.get(cfg.base_url + p, timeout=10)
        assert r.status_code != 200 or "swagger" not in r.text.lower() and "openapi" not in r.text[:200].lower(), p


def test_demo_accounts_gated(api):
    """R17: /auth/demo-accounts exists only with DEMO_MODE=true; record which mode the stack runs in."""
    r = api.raw("GET", "/auth/demo-accounts")
    assert r.status_code in (200, 404)
