"""Document loaders for txt/md/pdf (no langchain-community, R2): type detection, text extraction."""
from __future__ import annotations

import io
import logging
import re
from pathlib import PurePosixPath
from typing import Any

import yaml

from app.ai.contracts import MediaType
from app.ai.errors import DocumentParseError, UnsupportedDocumentError

log = logging.getLogger(__name__)

EXTENSION_MEDIA_TYPES: dict[str, MediaType] = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".pdf": "application/pdf",
}
_FRONT_MATTER_RE = re.compile(r"\A﻿?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_PDF_MAGIC = b"%PDF-"


def media_type_for_extension(filename: str) -> MediaType:
    ext = PurePosixPath(filename.replace("\\", "/")).suffix.lower()
    mt = EXTENSION_MEDIA_TYPES.get(ext)
    if mt is None:
        raise UnsupportedDocumentError(f"unsupported file extension {ext or '(none)'}")
    return mt


def _decode_utf8(content: bytes) -> str:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UnsupportedDocumentError("text documents must be UTF-8 encoded") from exc
    return text


def detect_media_type(filename: str, content: bytes) -> MediaType:
    """Extension whitelist + magic bytes (%PDF-) + UTF-8 check. Raises ``UnsupportedDocumentError``."""
    mt = media_type_for_extension(filename)
    if not content:
        raise UnsupportedDocumentError("empty file")
    if mt == "application/pdf":
        if not content.startswith(_PDF_MAGIC):
            raise UnsupportedDocumentError("file content is not a PDF")
        return mt
    if content.startswith(_PDF_MAGIC):
        raise UnsupportedDocumentError("PDF content with a text extension")
    if b"\x00" in content:
        raise UnsupportedDocumentError("binary content in a text document")
    _decode_utf8(content)
    return mt


def _extract_pdf(content: bytes, *, max_pages: int) -> tuple[str, int]:
    from pypdf import PdfReader  # noqa: PLC0415
    from pypdf.errors import PdfReadError  # noqa: PLC0415

    try:
        reader = PdfReader(io.BytesIO(content), strict=False)
        if reader.is_encrypted:
            try:
                ok = reader.decrypt("")
            except Exception as exc:  # noqa: BLE001
                raise DocumentParseError("encrypted PDF") from exc
            if not ok:
                raise DocumentParseError("encrypted PDF")
        n_pages = len(reader.pages)
        if n_pages > max_pages:
            raise DocumentParseError(f"PDF has {n_pages} pages (limit {max_pages})")
        texts: list[str] = []
        for page in reader.pages:
            texts.append(page.extract_text() or "")
    except DocumentParseError:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        raise DocumentParseError(f"cannot parse PDF: {type(exc).__name__}") from exc
    except Exception as exc:  # noqa: BLE001 — pypdf raises many types on malformed input
        raise DocumentParseError(f"cannot parse PDF: {type(exc).__name__}") from exc
    return "\n\n".join(t.strip() for t in texts if t is not None), n_pages


def extract_text(content: bytes, media_type: MediaType, *, max_pages: int, max_chars: int) -> tuple[str, int | None]:
    """Return (text, page_count). Raises ``DocumentParseError`` (or ``UnsupportedDocumentError``)."""
    page_count: int | None = None
    if media_type == "application/pdf":
        text, page_count = _extract_pdf(content, max_pages=max_pages)
    elif media_type in ("text/plain", "text/markdown"):
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise DocumentParseError("text is not valid UTF-8") from exc
    else:
        raise UnsupportedDocumentError(f"unsupported media type {media_type}")
    text = text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > max_chars:
        raise DocumentParseError(f"document has {len(text)} characters (limit {max_chars})")
    if not text.strip():
        raise DocumentParseError("document contains no extractable text")
    return text, page_count


def parse_front_matter(text: str) -> tuple[str, dict[str, Any] | None]:
    """Split YAML front-matter (``---`` ... ``---``) from the body. Invalid YAML raises ``DocumentParseError``."""
    m = _FRONT_MATTER_RE.match(text)
    if not m:
        return text, None
    try:
        data = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError as exc:
        raise DocumentParseError("invalid YAML front-matter") from exc
    if not isinstance(data, dict):
        raise DocumentParseError("front-matter must be a mapping")
    return text[m.end():], data


def strip_front_matter(text: str) -> str:
    """Remove YAML front-matter if present (lenient: malformed front-matter blocks are removed too)."""
    m = _FRONT_MATTER_RE.match(text)
    return text[m.end():] if m else text
