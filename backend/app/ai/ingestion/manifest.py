"""Knowledge-base manifest parser (DESIGN §8 WS2 "Manifest rules").

1. Every ``manifest.yaml`` entry is used.
2. Any other ``*.md``/``*.txt``/``*.pdf`` is also used, except names starting with ``_`` or ``.``,
   any ``README.md`` and directories starting with ``_`` (or ``.``). Metadata comes from YAML
   front-matter, else a sidecar ``<file>.meta.yaml``, else the manifest ``defaults``; missing
   fields are filled from ``defaults``.
3. Everything is validated with ``normalize_access_metadata``.

Invalid entries are collected (with their path) and reported together in one
``ManifestValidationError`` (a ``ManifestError``), which also carries the valid entries so that a
non-strict seeder can continue with them.
"""
from __future__ import annotations

import re
import uuid
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from app.ai.contracts import KB_DOC_NAMESPACE, KBEntry, MediaType
from app.ai.errors import DocumentParseError, ManifestError
from app.ai.ingestion.loaders import EXTENSION_MEDIA_TYPES, parse_front_matter
from app.core.access_policy import AccessMetadataError, normalize_access_metadata

MANIFEST_NAME = "manifest.yaml"
SIDECAR_SUFFIX = ".meta.yaml"
SUPPORTED_EXTENSIONS = frozenset({".md", ".txt", ".pdf"})
SECURE_DEFAULTS: dict[str, Any] = {"allowed_roles": ["staff", "admin"], "sensitivity": "internal", "lang": "el"}
_LANG_RE = re.compile(r"^[a-z]{2}$")
_METADATA_KEYS = {"title", "allowed_roles", "sensitivity", "lang"}
_MAX_TITLE = 255


class ManifestValidationError(ManifestError):
    """Raised by ``load_kb_entries`` when at least one entry is invalid."""

    def __init__(self, errors: list[tuple[str, str]], valid_entries: list[KBEntry]) -> None:
        self.errors = errors
        self.valid_entries = valid_entries
        lines = "; ".join(f"{p}: {msg}" for p, msg in errors[:20])
        more = f" (+{len(errors) - 20} more)" if len(errors) > 20 else ""
        super().__init__(f"{len(errors)} invalid knowledge-base entr{'y' if len(errors) == 1 else 'ies'}: {lines}{more}")


def kb_doc_id(rel_path: str) -> str:
    return str(uuid.uuid5(KB_DOC_NAMESPACE, "kb:" + rel_path))


def _is_ignored(rel: PurePosixPath) -> bool:
    if any(part.startswith(("_", ".")) for part in rel.parts[:-1]):
        return True
    name = rel.name
    if name.startswith(("_", ".")):
        return True
    if name.lower() == "readme.md":
        return True
    return False


def _parse_roles(value: Any) -> list[str]:
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, (list, tuple)):
        if not all(isinstance(v, str) for v in value):
            raise ManifestError("allowed_roles must be a list of strings")
        return [v.strip() for v in value]
    raise ManifestError("allowed_roles must be a list or comma-separated string")


def _derive_title(abs_path: Path, media_type: MediaType, body: str | None) -> str:
    if media_type == "text/markdown" and body:
        for line in body.splitlines():
            s = line.strip()
            if s.startswith("# "):
                return s[2:].strip()[:_MAX_TITLE]
            if s:
                continue
    stem = abs_path.name
    for ext in SUPPORTED_EXTENSIONS:
        if stem.lower().endswith(ext):
            stem = stem[: -len(ext)]
    return re.sub(r"[_\-]+", " ", stem).strip()[:_MAX_TITLE] or abs_path.name


def _read_text_head(abs_path: Path) -> str | None:
    try:
        return abs_path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None


def _load_yaml_mapping(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ManifestError(f"cannot read {path.name}: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise ManifestError(f"{path.name} must contain a mapping")
    return data


def _build_entry(kb_root: Path, rel: str, meta: dict[str, Any], defaults: dict[str, Any],
                 source: str, body: str | None) -> KBEntry:
    abs_path = (kb_root / rel)
    media_type = EXTENSION_MEDIA_TYPES.get(PurePosixPath(rel).suffix.lower())
    if media_type is None or PurePosixPath(rel).suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ManifestError("unsupported file extension")
    unknown = set(meta) - _METADATA_KEYS - {"path"}
    if unknown:
        raise ManifestError(f"unknown metadata keys: {', '.join(sorted(unknown))}")
    merged = {**defaults, **{k: v for k, v in meta.items() if v is not None}}
    try:
        roles, sens = normalize_access_metadata(_parse_roles(merged.get("allowed_roles", [])),
                                                str(merged.get("sensitivity", "")))
    except AccessMetadataError as exc:
        raise ManifestError(str(exc)) from exc
    lang = str(merged.get("lang", "el")).strip().lower()
    if not _LANG_RE.match(lang):
        raise ManifestError(f"invalid lang {lang!r}")
    title_raw = merged.get("title")
    if title_raw is not None and not isinstance(title_raw, str):
        raise ManifestError("title must be a string")
    title = (title_raw or "").strip()[:_MAX_TITLE] or _derive_title(abs_path, media_type, body)
    return KBEntry(rel_path=rel, abs_path=str(abs_path), doc_id=kb_doc_id(rel), title=title,
                   allowed_roles=roles, sensitivity=sens, lang=lang, media_type=media_type,
                   metadata_source=source)  # type: ignore[arg-type]


def _safe_rel(kb_root: Path, raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ManifestError("path must be a non-empty string")
    p = PurePosixPath(raw.strip().replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts:
        raise ManifestError("path must be relative and stay inside the knowledge base")
    resolved = (kb_root / p).resolve()
    if not resolved.is_relative_to(kb_root):
        raise ManifestError("path escapes the knowledge base")
    if not resolved.is_file():
        raise ManifestError("file not found")
    return p.as_posix()


def load_kb_entries(kb_dir: Path) -> list[KBEntry]:
    kb_root = Path(kb_dir).resolve()
    if not kb_root.is_dir():
        raise ManifestError(f"knowledge base directory not found: {kb_dir}")
    errors: list[tuple[str, str]] = []
    entries: dict[str, KBEntry] = {}
    defaults: dict[str, Any] = dict(SECURE_DEFAULTS)

    manifest_path = kb_root / MANIFEST_NAME
    documents: list[Any] = []
    if manifest_path.is_file():
        try:
            manifest = _load_yaml_mapping(manifest_path)
            if manifest.get("version", 1) != 1:
                raise ManifestError("unsupported manifest version (expected 1)")
            raw_defaults = manifest.get("defaults") or {}
            if not isinstance(raw_defaults, dict):
                raise ManifestError("defaults must be a mapping")
            unknown = set(raw_defaults) - (_METADATA_KEYS - {"title"})
            if unknown:
                raise ManifestError(f"unknown keys in defaults: {', '.join(sorted(unknown))}")
            defaults.update({k: v for k, v in raw_defaults.items() if v is not None})
            # Defaults must themselves be a valid access policy.
            normalize_access_metadata(_parse_roles(defaults["allowed_roles"]), str(defaults["sensitivity"]))
            documents = manifest.get("documents")
            if documents is None:
                documents = []
            if not isinstance(documents, list):
                raise ManifestError("documents must be a list")
        except (ManifestError, AccessMetadataError) as exc:
            raise ManifestValidationError([(MANIFEST_NAME, str(exc))], []) from exc

    for i, item in enumerate(documents):
        label = f"{MANIFEST_NAME}#documents[{i}]"
        try:
            if not isinstance(item, dict):
                raise ManifestError("entry must be a mapping")
            rel = _safe_rel(kb_root, item.get("path"))
            label = rel
            if rel in entries:
                raise ManifestError("duplicate manifest entry")
            body = None
            if not str(item.get("title") or "").strip() and rel.lower().endswith((".md", ".txt")):
                head = _read_text_head(kb_root / rel)
                if head is not None:
                    try:
                        body, fm = parse_front_matter(head)
                        if fm and isinstance(fm.get("title"), str):
                            item = {**item, "title": fm["title"]}
                    except DocumentParseError:
                        body = head
            entries[rel] = _build_entry(kb_root, rel, {k: v for k, v in item.items() if k != "path"},
                                        defaults, "manifest", body)
        except ManifestError as exc:
            errors.append((label, str(exc)))

    for path in sorted(kb_root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        try:
            rel_p = PurePosixPath(path.relative_to(kb_root).as_posix())
        except ValueError:
            continue
        if _is_ignored(rel_p):
            continue
        rel = rel_p.as_posix()
        if rel in entries:
            continue
        try:
            if not path.resolve().is_relative_to(kb_root):
                raise ManifestError("symlink escapes the knowledge base")
            meta: dict[str, Any] | None = None
            source = "defaults"
            body: str | None = None
            if path.suffix.lower() in (".md", ".txt"):
                text = _read_text_head(path)
                if text is None:
                    raise ManifestError("text file is not valid UTF-8")
                try:
                    body, fm = parse_front_matter(text)
                except DocumentParseError as exc:
                    raise ManifestError(str(exc)) from exc
                if fm and (set(fm) & _METADATA_KEYS):
                    meta = {k: v for k, v in fm.items() if k in _METADATA_KEYS}
                    source = "front_matter"
            sidecar = path.with_name(path.name + SIDECAR_SUFFIX)
            if meta is None and sidecar.is_file():
                meta = _load_yaml_mapping(sidecar)
                source = "sidecar"
            entries[rel] = _build_entry(kb_root, rel, meta or {}, defaults, source, body)
        except ManifestError as exc:
            errors.append((rel, str(exc)))

    result = [entries[k] for k in sorted(entries)]
    if errors:
        raise ManifestValidationError(errors, result)
    return result
