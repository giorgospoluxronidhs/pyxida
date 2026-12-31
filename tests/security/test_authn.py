"""Authentication: generic errors, no enumeration, no input echo, lockout (destructive, opt-in)."""
import statistics
import time

import pytest

from helpers import assert_envelope, unique


def test_wrong_password_generic(api):
    r = api.raw("POST", "/auth/login", json={"username": "maria.student", "password": "definitely-wrong-pw"})
    assert_envelope(r, 401, "invalid_credentials")
    assert "definitely-wrong-pw" not in r.text


def test_unknown_user_same_error_as_wrong_password(api):
    a = api.raw("POST", "/auth/login", json={"username": unique("nouser"), "password": "whatever-pw-123"})
    b = api.raw("POST", "/auth/login", json={"username": "maria.student", "password": "whatever-pw-123"})
    ea, eb = assert_envelope(a, 401), assert_envelope(b, 401)
    assert ea["code"] == eb["code"] and ea["message"] == eb["message"]


def test_timing_unknown_vs_known_user(api):
    """Dummy-hash equalisation: unknown usernames must not be answered much faster (enumeration)."""
    def t(user):
        t0 = time.perf_counter()
        api.raw("POST", "/auth/login", json={"username": user, "password": "wrong-password-xyz"})
        return time.perf_counter() - t0
    unknown = [t(unique("ghost")) for _ in range(3)]
    known = [t("nikos.student") for _ in range(3)]
    mu, mk = statistics.median(unknown), statistics.median(known)
    assert mu > 0.4 * mk, f"unknown-user logins much faster ({mu:.3f}s vs {mk:.3f}s): username enumeration"


def test_validation_error_does_not_echo_input(api):
    secret_like = "S3cr3t-" + "x" * 300
    r = api.raw("POST", "/auth/login", json={"username": "maria.student", "password": secret_like})
    assert r.status_code in (401, 422)
    assert secret_like not in r.text
    if r.status_code == 422:
        err = assert_envelope(r, 422, "validation_error")
        for d in err.get("details") or []:
            assert "input" not in d and "ctx" not in d


def test_me_requires_auth(api):
    assert_envelope(api.raw("GET", "/auth/me"), 401, "not_authenticated")


def test_me_returns_user(api, maria):
    r = api.authed("GET", "/auth/me", "maria.student")
    assert r.status_code == 200 and r.json()["role"] == "student" and "password" not in r.text.lower()


@pytest.mark.destructive
def test_lockout_and_admin_unlock(api, admin):
    """Creates a throwaway student, triggers the lockout (5 failures), checks the generic 429, unlocks it."""
    name, pw = unique("sectest").lower(), "Sectest-Password-" + unique("p")
    r = api.authed("POST", "/admin/users", "admin", json={"username": name, "password": pw, "display_name": "sectest",
                                                         "role": "student"})
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    try:
        for _ in range(5):
            api.raw("POST", "/auth/login", json={"username": name, "password": "wrong-password-000"})
        locked = api.raw("POST", "/auth/login", json={"username": name, "password": pw})
        assert_envelope(locked, 429, "too_many_attempts")
        assert "retry-after" in {k.lower() for k in locked.headers}
        assert api.authed("POST", f"/admin/users/{uid}/unlock", "admin").status_code == 204
        assert api.raw("POST", "/auth/login", json={"username": name, "password": pw}).status_code == 200
    finally:
        api.authed("PATCH", f"/admin/users/{uid}", "admin", json={"is_active": False})
