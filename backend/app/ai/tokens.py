"""Token counting with tiktoken ``cl100k_base`` and an offline-safe fallback.

The encoding is loaded lazily from ``TIKTOKEN_CACHE_DIR`` (pre-baked in the Docker image). If it
cannot be loaded (e.g. offline without a cache), counts fall back to ``ceil(len(text) / 4)``.
"""
from __future__ import annotations

import logging
import math
import threading
from typing import Any

log = logging.getLogger(__name__)

_lock = threading.Lock()
_encoding: Any = None
_failed = False


def _load() -> Any:
    global _encoding, _failed
    with _lock:
        if _encoding is not None or _failed:
            return _encoding
        try:
            import tiktoken  # noqa: PLC0415

            _encoding = tiktoken.get_encoding("cl100k_base")
        except Exception as exc:  # noqa: BLE001
            _failed = True
            log.warning("tiktoken cl100k_base unavailable, using length/4 estimate: %s", type(exc).__name__)
        return _encoding


def count_tokens(text: str) -> int:
    if not text:
        return 0
    enc = _load()
    if enc is None:
        return math.ceil(len(text) / 4)
    return len(enc.encode(text, disallowed_special=()))


def disable_tiktoken_for_tests() -> None:
    """Force the length/4 fallback (used by the offline test suite)."""
    global _failed, _encoding
    with _lock:
        _encoding = None
        _failed = True
