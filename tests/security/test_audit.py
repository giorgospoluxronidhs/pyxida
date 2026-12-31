"""Audit trail: security events are recorded, sanitised and the HMAC chain verifies."""
from helpers import unique


def _events(api, **params):
    r = api.authed("GET", "/admin/audit", "admin", params={"limit": 50, **params})
    assert r.status_code == 200
    return r.json()["items"]


def test_failed_login_audited_without_password(api):
    pw = "Wrong-" + unique("pw")
    api.raw("POST", "/auth/login", json={"username": "maria.student", "password": pw})
    ev = _events(api, event_type="login_fail")
    assert ev, "login_fail not audited"
    assert all(pw not in str(e["metadata"]) for e in ev)


def test_rbac_denial_audited(api):
    api.authed("GET", "/admin/users", "maria.student")
    ev = _events(api, event_type="rbac_denied")
    assert any(e["role"] == "student" for e in ev)


def test_chain_verifies(api):
    r = api.authed("GET", "/admin/audit/verify", "admin")
    v = r.json()
    assert r.status_code == 200 and v["valid"] is True and v["first_invalid_id"] is None and v["checked"] > 0
    assert len(v["head_hash"]) == 64


def test_audit_entries_are_chained(api):
    ev = _events(api)
    assert all(len(e["hash"]) == 64 and len(e["prev_hash"]) == 64 for e in ev)
    by_id = {e["id"]: e for e in ev}
    linked = [e for e in ev if e["id"] - 1 in by_id]
    assert all(e["prev_hash"] == by_id[e["id"] - 1]["hash"] for e in linked)


def test_no_secrets_in_audit_metadata(api, secrets_, cfg):
    text = str(_events(api, limit=200))
    for name in ["CANARY_TOKEN", "EVAL_MODE_KEY", *{u.password_env for u in cfg.users.values()}]:
        v = secrets_.get(name)
        if v:
            assert v not in text, f"{name} value found in audit metadata"
