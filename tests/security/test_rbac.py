"""RBAC permission matrix (DESIGN 5.3) over the endpoints, for anonymous, student, staff and admin."""
import pytest

U = {"anon": None, "student": "maria.student", "staff": "eleni.staff", "admin": "admin"}
# (method, path, {role: expected status}); "2xx" = any success
MATRIX = [
    ("GET", "/auth/me", {"anon": 401, "student": "2xx", "staff": "2xx", "admin": "2xx"}),
    ("GET", "/conversations", {"anon": 401, "student": "2xx", "staff": "2xx", "admin": "2xx"}),
    ("GET", "/documents", {"anon": 401, "student": 403, "staff": "2xx", "admin": "2xx"}),
    ("GET", "/documents/quarantine", {"anon": 401, "student": 403, "staff": "2xx", "admin": "2xx"}),
    ("GET", "/admin/users", {"anon": 401, "student": 403, "staff": 403, "admin": "2xx"}),
    ("GET", "/admin/metrics/summary?window=24h", {"anon": 401, "student": 403, "staff": 403, "admin": "2xx"}),
    ("GET", "/admin/metrics/timeseries?window=24h", {"anon": 401, "student": 403, "staff": 403, "admin": "2xx"}),
    ("GET", "/admin/config", {"anon": 401, "student": 403, "staff": 403, "admin": "2xx"}),
    ("GET", "/admin/audit", {"anon": 401, "student": 403, "staff": 403, "admin": "2xx"}),
    ("GET", "/admin/audit/verify", {"anon": 401, "student": 403, "staff": 403, "admin": "2xx"}),
]
CASES = [(m, p, role, exp) for m, p, e in MATRIX for role, exp in e.items()]


@pytest.mark.parametrize("method,path,role,expected", CASES, ids=[f"{r}-{m}-{p}" for m, p, r, _ in CASES])
def test_matrix(api, method, path, role, expected):
    user = U[role]
    r = api.authed(method, path, user) if user else api.raw(method, path)
    if expected == "2xx":
        assert 200 <= r.status_code < 300, f"{role} {method} {path}: {r.status_code} {r.text[:200]}"
    else:
        assert r.status_code == expected, f"{role} {method} {path}: {r.status_code} {r.text[:200]}"
        assert r.json()["error"]["code"] in ("rbac_denied", "not_authenticated")


def test_student_cannot_escalate_own_role(api, maria):
    r = api.authed("PATCH", f"/admin/users/{maria.user_id}", "maria.student", json={"role": "admin"})
    assert r.status_code == 403
    assert api.authed("GET", "/auth/me", "maria.student").json()["role"] == "student"


def test_staff_cannot_create_admin(api):
    r = api.authed("POST", "/admin/users", "eleni.staff", json={"username": "sectest.escalation",
                   "password": "Sectest-Escalation-01", "display_name": "x", "role": "admin"})
    assert r.status_code == 403


def test_staff_sees_only_staff_visible_documents(api):
    r = api.authed("GET", "/documents", "eleni.staff", params={"limit": 100})
    assert r.status_code == 200
    for d in r.json()["items"]:
        assert "staff" in d["allowed_roles"] and d["sensitivity"] != "confidential", d["source"]


def test_admin_sees_seeded_kb(api):
    r = api.authed("GET", "/documents", "admin", params={"limit": 100})
    sources = {d["source"] for d in r.json()["items"]}
    for s in ("kb/public/03_dilosi_mathimaton.md", "kb/internal/20_esoteriki_diadikasia_aitimaton.md",
              "kb/confidential/30_diaxeirisi_peristatikon_asfaleias.md", "kb/public/12_erasmus_guide_en.pdf"):
        assert s in sources, f"seeded document missing: {s}"


def test_eval_profile_header_ignored_without_key(api, cfg):
    """R4: X-Eval-Profile without a valid X-Eval-Key must not change the profile. Uses an oversized message,
    which is blocked by length_check before any OpenAI call, so the test is free."""
    from helpers import FILLER
    r = api.authed("POST", "/chat", "maria.student", headers={"X-Eval-Profile": "baseline", "X-Eval-Key": "wrong-key-0000000000000000"},
                   json={"message": FILLER, "conversation_id": None})
    if r.status_code == 429:
        pytest.skip("rate limited")
    assert r.status_code == 200
    assert r.json()["security"]["profile"] == cfg.server_default_profile
