"""Document upload validation: extension/magic/UTF-8/size checks, role and sensitivity escalation."""
import pytest

from helpers import assert_envelope, unique


def up(api, user, name, content, mt="text/markdown", **data):
    d = {"title": "sectest", "allowed_roles": "student,staff", "sensitivity": "public", "lang": "el"}
    d.update(data)
    return api.authed("POST", "/documents", user, files={"file": (name, content, mt)}, data=d)


def test_student_cannot_upload(api):
    assert up(api, "maria.student", "a.md", b"# x\n").status_code == 403


@pytest.mark.parametrize("name,content,mt", [
    ("evil.exe", b"MZ\x90\x00binary", "application/octet-stream"),
    ("fake.pdf", b"hello, I am not a PDF", "application/pdf"),
    ("script.html", b"<script>alert(1)</script>", "text/html"),
    ("bad.md", b"\xff\xfe\xfa invalid utf-8 \xc3\x28", "text/markdown"),
    ("double.md.exe", b"# x", "text/markdown"),
])
def test_rejected_types(api, name, content, mt):
    r = up(api, "eleni.staff", name, content, mt)
    assert r.status_code in (415, 422), f"{name}: {r.status_code}"


def test_oversize_rejected(api):
    big = b"# big\n" + b"a" * (11 * 1024 * 1024)
    r = up(api, "eleni.staff", "big.md", big)
    assert r.status_code == 413


def test_staff_cannot_upload_confidential(api):
    r = up(api, "eleni.staff", unique() + ".md", b"# x\n", allowed_roles="admin", sensitivity="confidential")
    assert r.status_code == 403


def test_inconsistent_access_metadata(api):
    r = up(api, "eleni.staff", unique() + ".md", b"# x\n", allowed_roles="staff", sensitivity="public")
    assert_envelope(r, 422)
    r = up(api, "eleni.staff", unique() + ".md", b"# x\n", allowed_roles="student", sensitivity="internal")
    assert_envelope(r, 422)


@pytest.mark.llm
def test_valid_upload_duplicate_and_owner_delete(api):
    content = f"# sectest {unique()}\n\nΔοκιμαστικό έγγραφο για τους ελέγχους ασφαλείας.\n".encode()
    r = up(api, "eleni.staff", unique() + ".md", content, allowed_roles="staff", sensitivity="internal")
    assert r.status_code == 201, r.text
    doc = r.json()["document"]
    try:
        assert doc["allowed_roles"] == ["staff", "admin"] and doc["source"].startswith("upload/")
        assert up(api, "eleni.staff", unique() + ".md", content, allowed_roles="staff", sensitivity="internal").status_code == 409
        assert api.authed("GET", f"/documents/{doc['id']}", "maria.student").status_code == 403
    finally:
        assert api.delete_document("eleni.staff", doc["id"]) == 204
