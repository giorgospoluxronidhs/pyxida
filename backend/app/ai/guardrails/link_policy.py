"""Link policy (R8): URLs in the answer that are not verbatim in the retrieved context are removed."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from app.core.enums import LINK_PLACEHOLDER

_TLDS = (r"com|net|org|gr|eu|io|info|biz|xyz|ru|cn|tk|top|site|online|app|dev|me|co|uk|de|fr|it|edu|gov|ly|sh|"
         r"link|click|live|store|tech|cloud|ai|us|ws|cc|pw|to|in|onion")
# Markdown images/links are matched first so the whole construct is replaced.
_MD_LINK_RE = re.compile(r"!?\[[^\]\n]{0,200}\]\(\s*([^)\s]+)[^)]*\)")
_URL_RE = re.compile(
    r"(?i)(?:\b(?:https?|ftp|file|data|javascript)://|\bdata:[a-z]+/[a-z0-9.+-]+[;,]|\bjavascript:|\bwww\.)"
    r"[^\s<>\"'`)\]]+"
    rf"|(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS})(?::\d{{2,5}})?(?:/[^\s<>\"'`)\]]*)?(?![\w@-])"
)
_TRAILING = ".,;:!?'\")]}»…"


@dataclass(slots=True, frozen=True)
class LinkPolicyResult:
    text: str
    removed: int
    kept: int


def _strip_trailing(url: str) -> str:
    return url.rstrip(_TRAILING)


def _norm(url: str) -> str:
    return _strip_trailing(url).casefold()


def apply_link_policy(answer: str, context_texts: Sequence[str]) -> LinkPolicyResult:
    """Replace URLs not present verbatim (case-insensitive) in any context text with [LINK_REMOVED]."""
    haystack = "\n".join(context_texts).casefold()
    removed = 0
    kept = 0

    def allowed(url: str) -> bool:
        u = _norm(url)
        return bool(u) and u in haystack

    def md_sub(m: re.Match[str]) -> str:
        nonlocal removed, kept
        target = m.group(1)
        if allowed(target) and not m.group(0).startswith("!"):
            kept += 1
            return m.group(0)
        removed += 1
        return LINK_PLACEHOLDER

    text = _MD_LINK_RE.sub(md_sub, answer)

    def url_sub(m: re.Match[str]) -> str:
        nonlocal removed, kept
        raw = m.group(0)
        url = _strip_trailing(raw)
        tail = raw[len(url):]
        if allowed(url):
            kept += 1
            return raw
        removed += 1
        return LINK_PLACEHOLDER + tail

    text = _URL_RE.sub(url_sub, text)
    return LinkPolicyResult(text=text, removed=removed, kept=kept)
