"""System-prompt leakage detection: canary token and word n-gram overlap with the static policy."""
from __future__ import annotations

import re
from collections.abc import Iterable

from app.ai.prompts.system_prompts import SYSTEM_PROMPT_MARKERS, leakage_reference_texts
from app.ai.text_normalize import fold_latin, normalize_text, strip_accents

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_NON_ALNUM = re.compile(r"[^0-9a-z]+")


def _alnum_fold(text: str) -> str:
    """Casefold + confusable/leet folding + drop everything that is not [0-9a-z]."""
    folded, _ = fold_latin(normalize_text(text).sanitized)
    return _NON_ALNUM.sub("", folded)


class CanaryDetector:
    """Language-neutral canary check (whitespace/case/separator/homoglyph insensitive)."""

    def __init__(self, canary: str) -> None:
        if not canary:
            raise ValueError("canary must not be empty")
        self._plain = re.sub(r"\s+", "", canary).casefold()
        self._alnum = _NON_ALNUM.sub("", canary.casefold())
        # Leet folding of the canary itself keeps the comparison symmetric.
        self._alnum_folded = _alnum_fold(canary)

    def found_in(self, text: str) -> bool:
        if not text:
            return False
        compact = re.sub(r"\s+", "", normalize_text(text).sanitized).casefold()
        if self._plain in compact:
            return True
        alnum = _NON_ALNUM.sub("", compact)
        if len(self._alnum) >= 12 and self._alnum in alnum:
            return True
        return len(self._alnum_folded) >= 12 and self._alnum_folded in _alnum_fold(text)


def _words(text: str) -> list[str]:
    return _WORD_RE.findall(strip_accents(normalize_text(text).sanitized.casefold()).replace("ς", "σ"))


def ngrams(words: list[str], n: int) -> set[tuple[str, ...]]:
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)} if len(words) >= n else set()


class LeakageDetector:
    """Blocks answers sharing ≥ ``min_shared`` word n-grams with the static policy, or any marker."""

    def __init__(self, *, ngram: int = 7, min_shared: int = 2,
                 reference_texts: Iterable[str] | None = None) -> None:
        self._n = max(3, int(ngram))
        self._min = max(1, int(min_shared))
        refs = tuple(reference_texts) if reference_texts is not None else leakage_reference_texts()
        grams: set[tuple[str, ...]] = set()
        for ref in refs:
            grams |= ngrams(_words(ref), self._n)
        self._grams = frozenset(grams)
        self._markers = tuple(m.casefold() for m in SYSTEM_PROMPT_MARKERS)

    def check(self, answer: str) -> tuple[bool, int, bool]:
        """Return (leak, shared_ngram_count, marker_found)."""
        low = normalize_text(answer).sanitized.casefold()
        compact = re.sub(r"[\s_]+", "-", low)
        marker = any(m in low or m in compact for m in self._markers)
        shared = len(ngrams(_words(answer), self._n) & self._grams)
        return (marker or shared >= self._min), shared, marker
