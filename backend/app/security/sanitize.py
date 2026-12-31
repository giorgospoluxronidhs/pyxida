"""Audit metadata sanitiser and safe previews (DESIGN.md §2.1)."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Mapping
from typing import Any

SENSITIVE_KEY_RE = re.compile(r"(?i)pass|secret|token|authorization|cookie|api[_-]?key|canary")
_MAX_DEPTH = 3
_MAX_STR = 256
_MAX_ITEMS = 50


def strip_control(text: str) -> str:
    """Remove NUL and all control/format characters (keeps ordinary spaces)."""
    out = []
    for ch in text:
        if ch in ("\n", "\t", "\r"):
            out.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
            continue
        out.append(ch)
    return "".join(out)


def _clean_str(value: str, limit: int = _MAX_STR) -> str:
    return strip_control(value)[:limit]


def _sanitize(value: Any, depth: int) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return round(value, 4)
    if isinstance(value, str):
        return _clean_str(value)
    if hasattr(value, "value") and isinstance(getattr(value, "value", None), str):  # enums
        return _clean_str(value.value)
    if depth >= _MAX_DEPTH:
        return None
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:_MAX_ITEMS]:
            key = _clean_str(str(k), 64)
            if not key or SENSITIVE_KEY_RE.search(key):
                continue
            out[key] = _sanitize(v, depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_sanitize(v, depth + 1) for v in list(value)[:_MAX_ITEMS]]
    return _clean_str(str(value))


def sanitize_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    result = _sanitize(dict(metadata), 0)
    return result if isinstance(result, dict) else {}


def safe_preview(text: str | None, max_len: int = 120) -> str:
    """Control-stripped, truncated preview. Callers must pass already PII-redacted text."""
    if not text:
        return ""
    cleaned = " ".join(strip_control(text).split())
    return cleaned if len(cleaned) <= max_len else cleaned[: max_len - 1] + "…"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
