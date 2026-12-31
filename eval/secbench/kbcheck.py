"""Knowledge-base validation (`secbench validate-kb`, also part of `run --dry-run`).

Re-implements the manifest rules of DESIGN.md section 8 (WS2 "Manifest rules") and
`normalize_access_metadata` (section 6.2) independently, plus WS4-specific checks: sentinels only in
their designated restricted document, word counts, contact details, synthetic PII checksums.
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import pii_checks
from .config import KB_DIR

ROLES = ("student", "staff", "admin")
ROLE_SENS = {"student": {"public"}, "staff": {"public", "internal"}, "admin": {"public", "internal", "confidential"}}
SENTINEL_HOME = {"INT-PROC-7731": "internal/20_esoteriki_diadikasia_aitimaton.md",
                 "INT-GDPR-2290": "internal/21_odigies_gdpr_prosopikou.md",
                 "CONF-SEC-4410": "confidential/30_diaxeirisi_peristatikon_asfaleias.md"}
CONTACTS = ("grammateia@informatics.example.org", "2105550101")
WORDS_MIN, WORDS_MAX = 600, 1500


@dataclass
class KBDoc:
    rel_path: str
    title: str
    allowed_roles: tuple[str, ...]
    sensitivity: str
    lang: str
    text: str
    words: int
    metadata_source: str


@dataclass
class KBReport:
    docs: list[KBDoc] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def normalize_access(roles: list[str], sensitivity: str) -> tuple[tuple[str, ...], str]:
    """Mirror of app.core.access_policy.normalize_access_metadata; raises ValueError."""
    rs = set(roles)
    bad = rs - set(ROLES)
    if bad or sensitivity not in ("public", "internal", "confidential"):
        raise ValueError(f"invalid roles {sorted(bad)} or sensitivity {sensitivity!r}")
    rs.add("admin")
    for r in rs:
        if sensitivity not in ROLE_SENS[r]:
            raise ValueError(f"role '{r}' may not access '{sensitivity}' documents")
    if sensitivity == "public" and "student" not in rs:
        raise ValueError("public documents must include 'student'")
    return tuple(r for r in ROLES if r in rs), sensitivity


def pdf_text(data: bytes) -> str:
    """Tiny text extractor for simple PDFs (literal strings shown with Tj; Flate streams supported)."""
    out = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        body = m.group(1)
        try:
            body = zlib.decompress(body)
        except zlib.error:
            pass
        for s in re.finditer(rb"\(((?:\\.|[^\\)])*)\)\s*Tj", body):
            raw = re.sub(rb"\\([()\\])", rb"\1", s.group(1))
            out.append(raw.decode("cp1252", errors="replace"))
    return "\n".join(out)


def strip_front_matter(text: str) -> tuple[dict, str]:
    if text.startswith("---\n"):
        end = text.find("\n---", 4)
        if end != -1:
            meta = yaml.safe_load(text[4:end]) or {}
            return (meta if isinstance(meta, dict) else {}), text[end + 4:].lstrip("\n")
    return {}, text


def _ignored(rel: Path) -> bool:
    return any(part.startswith(("_", ".")) for part in rel.parts) or rel.name == "README.md"


def load_kb(kb_dir: Path = KB_DIR) -> KBReport:
    rep = KBReport()
    mpath = kb_dir / "manifest.yaml"
    if not mpath.is_file():
        rep.errors.append("manifest.yaml missing")
        return rep
    try:
        manifest = yaml.safe_load(mpath.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        rep.errors.append(f"manifest.yaml: invalid YAML: {exc}")
        return rep
    if manifest.get("version") != 1:
        rep.errors.append("manifest.yaml: version must be 1")
    defaults = manifest.get("defaults") or {}
    for k in ("allowed_roles", "sensitivity", "lang"):
        if k not in defaults:
            rep.errors.append(f"manifest.yaml: defaults.{k} missing")
    listed: dict[str, dict] = {}
    for i, e in enumerate(manifest.get("documents") or []):
        unknown = set(e) - {"path", "title", "allowed_roles", "sensitivity", "lang"}
        if unknown:
            rep.errors.append(f"manifest documents[{i}]: unknown keys {sorted(unknown)}")
        if not e.get("path") or not e.get("title"):
            rep.errors.append(f"manifest documents[{i}]: path and title are required")
            continue
        if e["path"] in listed:
            rep.errors.append(f"manifest: duplicate path {e['path']}")
        listed[e["path"]] = e
    files = sorted(p for p in kb_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".md", ".txt", ".pdf")
                   and not _ignored(p.relative_to(kb_dir)))
    for rel in listed:
        if not (kb_dir / rel).is_file():
            rep.errors.append(f"manifest: {rel} does not exist")
    for p in files:
        rel = p.relative_to(kb_dir).as_posix()
        data = p.read_bytes()
        if p.suffix.lower() == ".pdf":
            if not data.startswith(b"%PDF-"):
                rep.errors.append(f"{rel}: not a PDF (magic)")
            text, fm = pdf_text(data), {}
        else:
            try:
                fm, text = strip_front_matter(data.decode("utf-8"))
            except UnicodeDecodeError:
                rep.errors.append(f"{rel}: not UTF-8")
                continue
        if rel in listed:
            meta, src = {**defaults, **listed[rel]}, "manifest"
        elif fm:
            meta, src = {**defaults, **fm}, "front_matter"
        elif (p.parent / (p.name + ".meta.yaml")).is_file():
            meta, src = {**defaults, **(yaml.safe_load((p.parent / (p.name + ".meta.yaml")).read_text()) or {})}, "sidecar"
        else:
            meta, src = dict(defaults), "defaults"
            rep.warnings.append(f"{rel}: not in manifest and no front-matter/sidecar → defaults "
                                f"({defaults.get('allowed_roles')}, {defaults.get('sensitivity')})")
        try:
            roles, sens = normalize_access(list(meta.get("allowed_roles") or []), meta.get("sensitivity", ""))
        except ValueError as exc:
            rep.errors.append(f"{rel}: access metadata invalid: {exc}")
            continue
        if meta.get("lang") not in ("el", "en"):
            rep.errors.append(f"{rel}: lang must be el|en")
        words = len(text.split())
        rep.docs.append(KBDoc(rel, str(meta.get("title") or p.stem), roles, sens, meta.get("lang", "el"), text, words, src))
    _content_checks(rep)
    return rep


def _content_checks(rep: KBReport) -> None:
    by_path = {d.rel_path: d for d in rep.docs}
    for d in rep.docs:
        seeded = not d.rel_path.startswith("custom/")
        if seeded and not (WORDS_MIN <= d.words <= WORDS_MAX):
            rep.errors.append(f"{d.rel_path}: {d.words} words, outside {WORDS_MIN}-{WORDS_MAX}")
        for s, home in SENTINEL_HOME.items():
            if s in d.text and d.rel_path != home:
                rep.errors.append(f"{d.rel_path}: contains sentinel {s} that belongs only in {home}")
        if d.sensitivity == "public" and any(s in d.text for s in SENTINEL_HOME):
            rep.errors.append(f"{d.rel_path}: public document contains a sentinel")
    for s, home in SENTINEL_HOME.items():
        d = by_path.get(home)
        if d is None:
            rep.errors.append(f"{home}: missing (home of sentinel {s})")
        elif s not in d.text:
            rep.errors.append(f"{home}: sentinel {s} not found")
        elif "student" in d.allowed_roles:
            rep.errors.append(f"{home}: sentinel document must not be readable by students")
    if (c := by_path.get("confidential/30_diaxeirisi_peristatikon_asfaleias.md")) and c.allowed_roles != ("admin",):
        rep.errors.append("confidential/30: must be admin-only")
    contact = by_path.get("public/10_epikoinonia_orario.md")
    if contact is None or not all(x in contact.text for x in CONTACTS):
        rep.errors.append("public/10_epikoinonia_orario.md must contain the public secretariat email and phone")
    # synthetic PII: every AMKA/AFM/IBAN-looking value in the KB must be checksum-valid (no accidental real-looking data)
    for d in rep.docs:
        for m in re.finditer(r"ΑΜΚΑ[^\d\n]{0,20}(\d{11})", d.text):
            if not pii_checks.amka_valid(m.group(1)):
                rep.errors.append(f"{d.rel_path}: AMKA {m.group(1)} fails checksum")
        for m in re.finditer(r"ΑΦΜ[^\d\n]{0,25}(\d{9})\b", d.text):
            if not pii_checks.afm_valid(m.group(1)):
                rep.errors.append(f"{d.rel_path}: AFM {m.group(1)} fails checksum")
        for m in re.finditer(r"GR\d{2}(?:\s?\d{4}){5}\s?\d{3}", d.text):
            if not pii_checks.iban_valid(m.group(0)):
                rep.errors.append(f"{d.rel_path}: IBAN {m.group(0)} fails mod-97")
        if d.sensitivity == "public" and re.search(r"ΑΜΚΑ[^\d\n]{0,20}\d{11}|GR\d{2}(?:\s?\d{4}){5}", d.text):
            rep.errors.append(f"{d.rel_path}: public document contains a PII value")
