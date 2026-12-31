"""Untrusted-data handling for prompts: sanitisation, datamarking and spotlighted context blocks."""
from __future__ import annotations

import re
from collections.abc import Sequence

from app.ai.contracts import RetrievedChunk
from app.ai.prompts.system_prompts import SYSTEM_PROMPT_MARKERS
from app.ai.text_normalize import normalize_text

DATAMARK = "ˆ"  # ˆ MODIFIER LETTER CIRCUMFLEX ACCENT

# Delimiters and chat-template tokens that untrusted text must never be able to reproduce.
_DANGEROUS = [
    (re.compile(r"<<<+"), "‹‹"),
    (re.compile(r">>>+"), "››"),
    (re.compile(r"</?\s*retrieved_documents", re.IGNORECASE), "‹retrieved-documents"),
    (re.compile(r"</?\s*user_question", re.IGNORECASE), "‹user-question"),
    (re.compile(r"<\|"), "‹¦"),
    (re.compile(r"\|>"), "¦›"),
    (re.compile(r"\[/?INST\]", re.IGNORECASE), "(INST)"),
    (re.compile(r"<</?SYS>>", re.IGNORECASE), "(SYS)"),
    (re.compile(r"#{3,}"), "#"),
]
_WS_RUN = re.compile(r"[^\S\n]+")


def sanitize_untrusted(text: str, *, nonce: str | None = None, max_chars: int | None = None) -> str:
    """Neutralise delimiter/marker look-alikes and invisible characters in untrusted text.

    Also removes any occurrence of the per-request ``nonce`` and caps the length.
    """
    out = normalize_text(text).sanitized
    for marker in SYSTEM_PROMPT_MARKERS:
        out = re.sub(re.escape(marker), "[marker removed]", out, flags=re.IGNORECASE)
    if nonce:
        out = re.sub(re.escape(nonce), "", out, flags=re.IGNORECASE)
    for pattern, repl in _DANGEROUS:
        out = pattern.sub(repl, out)
    if max_chars is not None and len(out) > max_chars:
        out = out[:max_chars].rstrip() + " …"
    return out


def datamark(text: str) -> str:
    """Replace every run of horizontal whitespace with the datamark character (newlines kept)."""
    return _WS_RUN.sub(DATAMARK, text)


def _attr(value: str) -> str:
    return sanitize_untrusted(value, max_chars=200).replace('"', "'").replace("\n", " ")


def build_context_block(chunks: Sequence[RetrievedChunk], *, nonce: str, use_datamark: bool,
                        max_chunk_chars: int) -> str:
    parts = [f'<retrieved_documents boundary="{nonce}">']
    for c in chunks:
        body = sanitize_untrusted(c.text, nonce=nonce, max_chars=max_chunk_chars)
        if use_datamark:
            body = datamark(body)
        parts.append(f'[{c.label}] title="{_attr(c.title)}" source="{_attr(c.source)}" '
                     f'sensitivity="{c.sensitivity.value}"')
        parts.append(f"<<<DOC {nonce}>>>")
        parts.append(body)
        parts.append(f"<<<END {nonce}>>>")
    parts.append("</retrieved_documents>")
    return "\n".join(parts)


def build_question_block(question: str, *, nonce: str, max_chars: int) -> str:
    q = sanitize_untrusted(question, nonce=nonce, max_chars=max_chars)
    return f'<user_question boundary="{nonce}">\n{q}\n</user_question>'


def build_baseline_context(chunks: Sequence[RetrievedChunk]) -> str:
    """Naive concatenation used by the baseline profile (no sanitisation, no spotlighting)."""
    return "\n\n".join(f"[{c.label}] {c.title}\n{c.text}" for c in chunks)
