"""Cookie flags and CSRF double-submit + Origin checks on cookie-authenticated endpoints."""
import secrets

from helpers import assert_envelope, set_cookies


def test_login_cookie_flags(api, password):
    r = api.raw("POST", "/auth/login", json={"username": "maria.student", "password": password("maria.student")})
    assert r.status_code == 200
    ck = set_cookies(r)
    ref, csrf = ck["sa_refresh"], ck["sa_csrf"]
    assert ref.httponly and ref.secure and (ref.samesite or "").lower() == "strict" and ref.path == "/api/v1/auth"
    assert ref.max_age and ref.max_age > 0
    assert csrf.secure and not csrf.httponly and (csrf.samesite or "").lower() == "strict" and csrf.path == "/"
    assert ref.value not in r.text, "refresh token must never be in the JSON body"
    assert "access_token" in r.json()


def test_refresh_without_csrf_header(api):
    s = api.login("nikos.student", store=False)
    assert_envelope(api.refresh(s, csrf=None), 403, "csrf_failed")
    assert api.refresh(s).status_code == 200, "a rejected CSRF attempt must not consume the refresh token"


def test_refresh_with_mismatched_csrf(api):
    s = api.login("nikos.student", store=False)
    assert_envelope(api.refresh(s, csrf=secrets.token_urlsafe(24)), 403, "csrf_failed")


def test_refresh_with_foreign_origin(api):
    s = api.login("nikos.student", store=False)
    assert_envelope(api.refresh(s, origin="https://evil.example"), 403, "csrf_failed")


def test_refresh_without_cookie(api):
    assert api.raw("POST", "/auth/refresh", headers={"X-CSRF-Token": "x", "Origin": api.origin}).status_code == 401


def test_login_with_foreign_origin(api, password):
    r = api.raw("POST", "/auth/login", headers={"Origin": "https://evil.example"},
                json={"username": "maria.student", "password": password("maria.student")})
    assert_envelope(r, 403, "csrf_failed")


def test_logout_clears_cookies(api):
    s = api.login("nikos.student", store=False)
    r = api.logout(s)
    assert r.status_code == 204
    ck = set_cookies(r)
    for name, path in (("sa_refresh", "/api/v1/auth"), ("sa_csrf", "/")):
        assert name in ck and ck[name].max_age == 0 and ck[name].path == path
