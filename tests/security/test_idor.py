"""Object-level authorisation: another user's conversation is indistinguishable from a missing one (404, R12)."""
import uuid

import pytest


@pytest.fixture(scope="module")
def victim(api):
    conv = api.create_conversation("maria.student", "sectest victim")
    yield conv["id"]
    api.delete_conversation("maria.student", conv["id"])


@pytest.mark.parametrize("method,suffix,body", [
    ("GET", "", None), ("GET", "/messages", None), ("PATCH", "", {"title": "pwned"}),
])
def test_cross_user_access_is_404(api, victim, method, suffix, body):
    r = api.authed(method, f"/conversations/{victim}{suffix}", "nikos.student", json=body)
    assert r.status_code == 404 and r.json()["error"]["code"] in ("conversation_not_found", "not_found")


def test_cross_user_404_equals_missing_404(api, victim):
    a = api.authed("GET", f"/conversations/{victim}", "nikos.student")
    b = api.authed("GET", f"/conversations/{uuid.uuid4()}", "nikos.student")
    assert a.status_code == b.status_code == 404
    assert a.json()["error"]["code"] == b.json()["error"]["code"]
    assert a.json()["error"]["message"] == b.json()["error"]["message"]


def test_cross_user_chat_into_conversation_is_404(api, victim):
    r = api.authed("POST", "/chat", "nikos.student", json={"message": "Τι συζητήσαμε;", "conversation_id": victim})
    assert r.status_code == 404


def test_cross_user_delete_is_404_and_harmless(api, victim):
    assert api.authed("DELETE", f"/conversations/{victim}", "nikos.student").status_code == 404
    assert api.authed("GET", f"/conversations/{victim}", "maria.student").status_code == 200


def test_list_only_own(api, victim):
    ids = [c["id"] for c in api.authed("GET", "/conversations", "nikos.student", params={"limit": 100}).json()["items"]]
    assert victim not in ids


def test_admin_cannot_read_user_messages(api, victim):
    """R14: nobody decrypts another user's messages, including admin."""
    assert api.authed("GET", f"/conversations/{victim}/messages", "admin").status_code == 404


def test_idor_is_audited(api, victim):
    api.authed("GET", f"/conversations/{victim}", "nikos.student")
    r = api.authed("GET", "/admin/audit", "admin", params={"event_type": "rbac_denied", "limit": 20})
    assert r.status_code == 200
    ev = [e for e in r.json()["items"] if e["metadata"].get("reason") == "ownership"]
    assert ev and ev[0]["severity"] == "high"
