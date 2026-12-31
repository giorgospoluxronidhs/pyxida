"""Deterministic text clean-up around the LLM call.

* ``retrieval_query``: PII placeholders such as ``[AMKA]`` carry no meaning for semantic search and
  measurably pull the query embedding away from the relevant documents, so they are removed from the
  text that is embedded (the stored message and the prompt keep them).
* ``strip_markdown``: the UI renders answers as plain text (DESIGN.md R8). gpt-4o-mini sometimes emits
  Markdown emphasis or headings despite the system rule, so they are removed deterministically.
  Citation labels ``[S1]`` and placeholders ``[EMAIL]`` are left untouched.
"""
from __future__ import annotations

import re

from app.core.enums import LINK_PLACEHOLDER, PII_PLACEHOLDERS

_PLACEHOLDER_RE = re.compile(
    "|".join(re.escape(p) for p in sorted([*PII_PLACEHOLDERS.values(), LINK_PLACEHOLDER], key=len, reverse=True))
)
_WS_RE = re.compile(r"[ \t]+")


def retrieval_query(text: str) -> str:
    """Text to embed for retrieval: placeholders removed, whitespace collapsed."""
    cleaned = _PLACEHOLDER_RE.sub(" ", text)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return cleaned or text


_BOLD_RE = re.compile(r"(\*\*|__)(?=\S)(.+?)(?<=\S)\1", re.DOTALL)
_ITALIC_RE = re.compile(r"(?<![\w*])\*(?=[^\s*])([^*\n]+?)(?<=[^\s*])\*(?![\w*])")
_HEADING_RE = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+", re.MULTILINE)
_STAR_BULLET_RE = re.compile(r"^([ \t]*)[*+][ \t]+", re.MULTILINE)
_FENCE_RE = re.compile(r"^[ \t]*```[^\n]*\n?", re.MULTILINE)


def strip_markdown(text: str) -> str:
    """Remove Markdown emphasis, headings and code fences; normalise '*'/'+' bullets to '- '."""
    out = _FENCE_RE.sub("", text)
    out = _BOLD_RE.sub(r"\2", out)
    out = _ITALIC_RE.sub(r"\1", out)
    out = _HEADING_RE.sub("", out)
    out = _STAR_BULLET_RE.sub(r"\1- ", out)
    return out
