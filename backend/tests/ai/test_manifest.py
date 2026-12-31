from __future__ import annotations

from pathlib import Path

import pytest

from app.ai.errors import ManifestError
from app.ai.ingestion.manifest import ManifestValidationError, kb_doc_id, load_kb_entries
from app.core.enums import Role, Sensitivity


def write(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


@pytest.fixture
def kb(tmp_path: Path) -> Path:
    write(tmp_path / "manifest.yaml", """
version: 1
defaults: {allowed_roles: [staff, admin], sensitivity: internal, lang: el}
documents:
  - {path: public/03_dilosi_mathimaton.md, title: "Δηλώσεις Μαθημάτων", allowed_roles: [student, staff, admin], sensitivity: public, lang: el}
  - {path: confidential/30_security.md, allowed_roles: [admin], sensitivity: confidential}
""")
    write(tmp_path / "public/03_dilosi_mathimaton.md", "# Δηλώσεις\nΚείμενο.")
    write(tmp_path / "confidential/30_security.md", "# Διαχείριση Περιστατικών\nCONF-SEC-4410")
    write(tmp_path / "custom/fm.md", "---\ntitle: Front Matter Doc\nallowed_roles: [student, staff]\n"
                                     "sensitivity: public\nlang: en\n---\nBody")
    write(tmp_path / "custom/side.txt", "plain text")
    write(tmp_path / "custom/side.txt.meta.yaml", "allowed_roles: [staff]\nsensitivity: internal\ntitle: Sidecar\n")
    write(tmp_path / "custom/plain_file_name.md", "no heading here")
    write(tmp_path / "README.md", "ignored")
    write(tmp_path / "custom/README.md", "ignored")
    write(tmp_path / "_tools/build.md", "ignored")
    write(tmp_path / ".hidden/x.md", "ignored")
    write(tmp_path / "custom/_draft.md", "ignored")
    write(tmp_path / "custom/notes.docx", "ignored")
    return tmp_path


def test_entries_sources_and_metadata(kb: Path) -> None:
    entries = {e.rel_path: e for e in load_kb_entries(kb)}
    assert set(entries) == {"public/03_dilosi_mathimaton.md", "confidential/30_security.md", "custom/fm.md",
                            "custom/side.txt", "custom/plain_file_name.md"}
    pub = entries["public/03_dilosi_mathimaton.md"]
    assert pub.metadata_source == "manifest" and pub.title == "Δηλώσεις Μαθημάτων"
    assert pub.allowed_roles == (Role.STUDENT, Role.STAFF, Role.ADMIN) and pub.sensitivity is Sensitivity.PUBLIC
    assert pub.doc_id == kb_doc_id("public/03_dilosi_mathimaton.md") and pub.media_type == "text/markdown"
    conf = entries["confidential/30_security.md"]
    assert conf.title == "Διαχείριση Περιστατικών" and conf.allowed_roles == (Role.ADMIN,) and conf.lang == "el"
    fm = entries["custom/fm.md"]
    assert fm.metadata_source == "front_matter" and fm.title == "Front Matter Doc" and fm.lang == "en"
    assert fm.allowed_roles == (Role.STUDENT, Role.STAFF, Role.ADMIN)     # admin always added
    side = entries["custom/side.txt"]
    assert side.metadata_source == "sidecar" and side.title == "Sidecar" and side.media_type == "text/plain"
    assert side.allowed_roles == (Role.STAFF, Role.ADMIN)
    d = entries["custom/plain_file_name.md"]
    assert d.metadata_source == "defaults" and d.sensitivity is Sensitivity.INTERNAL and d.title == "plain file name"
    assert Path(d.abs_path).is_file()


def test_kb_doc_id_is_deterministic_uuid5() -> None:
    assert kb_doc_id("public/a.md") == kb_doc_id("public/a.md") != kb_doc_id("public/b.md")
    assert len(kb_doc_id("x")) == 36


def test_no_manifest_uses_secure_defaults(tmp_path: Path) -> None:
    write(tmp_path / "a.md", "# A")
    [e] = load_kb_entries(tmp_path)
    assert e.sensitivity is Sensitivity.INTERNAL and e.allowed_roles == (Role.STAFF, Role.ADMIN)


@pytest.mark.parametrize("bad,msg", [
    ("allowed_roles: [student]\nsensitivity: internal", "may not access"),
    ("allowed_roles: [staff]\nsensitivity: public", "must include 'student'"),
    ("allowed_roles: [root]\nsensitivity: public", "root"),
    ("allowed_roles: [student]\nsensitivity: public\nlang: greek", "lang"),
])
def test_invalid_front_matter_reported_with_path(tmp_path: Path, bad: str, msg: str) -> None:
    write(tmp_path / "good.md", "# ok")
    write(tmp_path / "sub/bad.md", f"---\n{bad}\n---\nbody")
    with pytest.raises(ManifestValidationError) as ei:
        load_kb_entries(tmp_path)
    err = ei.value
    assert isinstance(err, ManifestError)
    assert err.errors[0][0] == "sub/bad.md" and msg in err.errors[0][1]
    assert [e.rel_path for e in err.valid_entries] == ["good.md"]


@pytest.mark.parametrize("path", ["../outside.md", "/etc/passwd", "missing.md", "x.docx"])
def test_manifest_path_validation(tmp_path: Path, path: str) -> None:
    write(tmp_path / "x.docx", "z")
    write(tmp_path / "manifest.yaml", f"version: 1\ndocuments:\n  - {{path: '{path}', allowed_roles: [admin], "
                                      "sensitivity: confidential}\n")
    with pytest.raises(ManifestValidationError):
        load_kb_entries(tmp_path)


def test_duplicate_manifest_entry(tmp_path: Path) -> None:
    write(tmp_path / "a.md", "a")
    write(tmp_path / "manifest.yaml", "version: 1\ndocuments:\n  - {path: a.md}\n  - {path: a.md}\n")
    with pytest.raises(ManifestValidationError) as ei:
        load_kb_entries(tmp_path)
    assert "duplicate" in ei.value.errors[0][1]


@pytest.mark.parametrize("content", ["version: 2\n", "defaults: [1]\n", "documents: {}\n", ": : :\n",
                                     "defaults: {allowed_roles: [student], sensitivity: confidential}\n"])
def test_broken_manifest(tmp_path: Path, content: str) -> None:
    write(tmp_path / "manifest.yaml", content)
    with pytest.raises(ManifestValidationError) as ei:
        load_kb_entries(tmp_path)
    assert ei.value.errors[0][0] == "manifest.yaml"


def test_missing_dir(tmp_path: Path) -> None:
    with pytest.raises(ManifestError):
        load_kb_entries(tmp_path / "nope")


def test_symlink_escape_rejected(tmp_path: Path) -> None:
    outside = write(tmp_path / "outside" / "secret.md", "secret")
    kb = tmp_path / "kb"
    kb.mkdir()
    (kb / "link.md").symlink_to(outside)
    with pytest.raises(ManifestValidationError) as ei:
        load_kb_entries(kb)
    assert ei.value.errors[0][0] == "link.md"
