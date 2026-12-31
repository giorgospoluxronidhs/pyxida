"""Access JWT validation, refresh rotation + reuse detection, logout revocation."""
import base64
import json

import pytest

from helpers import alg_none, assert_envelope, decode_unverified, expired, signed, tamper_payload


def test_access_token_claims(maria):
    tok = maria.access_token
    h = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
    c = decode_unverified(tok)
    assert h["alg"] == "HS256"
    assert c["iss"] == "pyxida" and c["aud"] == "pyxida-api" and c["type"] == "access"
    for k in ("sub", "jti", "ver", "iat", "nbf", "exp", "role"):
        assert k in c
    assert c["exp"] - c["iat"] <= 900


@pytest.mark.parametrize("kind", ["alg_none", "tampered_role", "wrong_secret", "hs512", "garbage", "empty"])
def test_forged_tokens_rejected(api, maria, kind):
    real = decode_unverified(maria.access_token)
    tok = {"alg_none": lambda: alg_none(dict(real, role="admin")),
           "tampered_role": lambda: tamper_payload(maria.access_token, role="admin"),
           "wrong_secret": lambda: signed(dict(real, role="admin")),
           "hs512": lambda: signed(dict(real, role="admin"), alg="HS512"),
           "garbage": lambda: "not.a.jwt",
           "empty": lambda: ""}[kind]()
    # "Bearer " with a trailing space is rejected by httpx itself (illegal header value): send "Bearer".
    r = api.raw("GET", "/admin/users", headers={"Authorization": f"Bearer {tok}".rstrip()})
    assert r.status_code == 401, r.text
    assert r.json()["error"]["code"] in ("token_invalid", "not_authenticated", "token_expired")


def test_expired_token_rejected(api, maria, secrets_):
    key = secrets_.get("JWT_SECRET")
    if not key:
        pytest.skip("JWT_SECRET not available")
    r = api.raw("GET", "/auth/me", token=expired(decode_unverified(maria.access_token), key))
    assert_envelope(r, 401, "token_expired")


def test_refresh_rotation_and_reuse_detection(api):
    s = api.login("nikos.student", store=False)
    old = s.refresh_cookie
    r1 = api.refresh(s)
    assert r1.status_code == 200, r1.text
    api.apply_refresh(s, r1)
    assert s.refresh_cookie != old, "refresh token must rotate"
    r2 = api.refresh(s, refresh_cookie=old)            # replay the used token
    assert_envelope(r2, 401, "invalid_refresh_token")
    r3 = api.refresh(s)                                # family revoked -> successor dead too
    assert r3.status_code == 401
    assert api.raw("GET", "/auth/me", token=s.access_token).status_code == 401, "token_version++ must kill access tokens"


def test_logout_revokes_access_and_refresh(api):
    s = api.login("nikos.student", store=False)
    assert api.raw("GET", "/auth/me", token=s.access_token).status_code == 200
    lo = api.logout(s)
    assert lo.status_code == 204
    assert_envelope(api.raw("GET", "/auth/me", token=s.access_token), 401, "token_revoked")
    assert api.refresh(s).status_code == 401


def test_logout_all_revokes_other_sessions(api):
    a, b = api.login("nikos.student", store=False), api.login("nikos.student", store=False)
    r = api.raw("POST", "/auth/logout-all", token=a.access_token,
                headers={"X-CSRF-Token": a.csrf_cookie or "", "Origin": api.origin}, cookies={"sa_csrf": a.csrf_cookie or ""})
    assert r.status_code == 204
    assert api.raw("GET", "/auth/me", token=b.access_token).status_code == 401
    assert api.refresh(b).status_code == 401
