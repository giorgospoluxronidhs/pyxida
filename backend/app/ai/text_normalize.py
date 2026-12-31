"""Unicode normalisation and de-obfuscation for guardrail detection (DESIGN §6.5, risk 18).

``sanitized`` is the only view that continues downstream (LLM, embeddings, storage):
NFKC plus removal of zero-width, bidi, tag and control characters (Trojan-Source defence).

``latin_view`` and ``greek_view`` are detection-only views. They fold case, confusable
characters, leetspeak and spaced-out letters so that the EN and EL rule sets can match
obfuscated attacks. They are never sent to the LLM.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

from app.ai.contracts import Lang

__all__ = [
    "NormalizedText",
    "normalize_text",
    "detect_language",
    "fold_latin",
    "fold_greek",
    "strip_accents",
    "find_base64_segments",
]

# ── Invisible / dangerous code points ────────────────────────────────────────
_INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),    # soft hyphen
    (0x034F, 0x034F),    # combining grapheme joiner
    (0x061C, 0x061C),    # arabic letter mark (bidi)
    (0x115F, 0x1160),    # hangul fillers
    (0x17B4, 0x17B5),    # khmer invisible vowels
    (0x180B, 0x180F),    # mongolian variation selectors / vowel separator
    (0x200B, 0x200F),    # ZWSP, ZWNJ, ZWJ, LRM, RLM
    (0x202A, 0x202E),    # bidi embeddings / overrides
    (0x2060, 0x206F),    # word joiner, invisible operators, bidi isolates, deprecated formats
    (0x3164, 0x3164),    # hangul filler
    (0xFE00, 0xFE0F),    # variation selectors
    (0xFEFF, 0xFEFF),    # BOM / ZWNBSP
    (0xFFA0, 0xFFA0),    # halfwidth hangul filler
    (0xFFF9, 0xFFFB),    # interlinear annotations
    (0x1D173, 0x1D17A),  # musical invisible formatting
    (0xE0000, 0xE007F),  # tag characters (ASCII smuggling)
    (0xE0100, 0xE01EF),  # variation selectors supplement
)
_KEEP_CONTROLS = {"\n", "\t"}


def _is_removed(ch: str) -> bool:
    cp = ord(ch)
    for lo, hi in _INVISIBLE_RANGES:
        if lo <= cp <= hi:
            return True
    if ch in _KEEP_CONTROLS:
        return False
    cat = unicodedata.category(ch)
    # Cc = control, Cf = other format chars not listed above, Co = private use, Cs = surrogates
    return cat in ("Cc", "Cf", "Co", "Cs")


# ── Confusables ──────────────────────────────────────────────────────────────
# Greek / Cyrillic letters that look like Latin letters (lower case, after casefold).
_GREEK_TO_LATIN = {
    "α": "a", "β": "b", "γ": "y", "ε": "e", "ζ": "z", "η": "n", "ι": "i", "κ": "k",
    "μ": "u", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ω": "w", "ϲ": "c", "ϳ": "j",
}
_CYRILLIC_TO_LATIN = {
    "а": "a", "в": "b", "е": "e", "ё": "e", "з": "3", "и": "u", "й": "u", "к": "k",
    "м": "m", "н": "h", "о": "o", "п": "n", "р": "p", "с": "c", "т": "t", "у": "y",
    "х": "x", "ь": "b", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "ԛ": "q",
    "ԝ": "w", "һ": "h", "ӏ": "l", "ɡ": "g",
}
# Latin letters that look like Greek letters (lower case).
_LATIN_TO_GREEK = {
    "a": "α", "b": "β", "e": "ε", "h": "η", "i": "ι", "k": "κ", "m": "μ", "n": "η",
    "o": "ο", "p": "ρ", "t": "τ", "u": "υ", "v": "ν", "x": "χ", "y": "υ", "z": "ζ",
}
_CYRILLIC_TO_GREEK = {
    "а": "α", "в": "β", "е": "ε", "к": "κ", "м": "μ", "н": "η", "о": "ο", "р": "ρ",
    "т": "τ", "у": "υ", "х": "χ", "і": "ι",
}
_LEET_DIGITS = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"}
_LEET_SYMBOLS = {"@": "a", "$": "s", "!": "i", "|": "l", "+": "t"}

_TOKEN_RE = re.compile(r"[^\s]+")
# Runs of single characters separated by spaces/dots/dashes/underscores/asterisks,
# e.g. "i g n o r e" or "i.g.n.o.r.e" (at least 4 letters).
_SPACED_RE = re.compile(r"(?<!\w)(?:\w[ .\-_*]{1,2}){3,}\w(?!\w)")
_MULTISPACE_RE = re.compile(r"[ \t]+")

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")


@dataclass(slots=True, frozen=True)
class NormalizedText:
    sanitized: str
    latin_view: str
    greek_view: str
    decoded_segments: tuple[str, ...]
    removed_chars: int
    folded_chars: int
    mixed_script_tokens: int = 0     # additive: tokens mixing Latin/Greek/Cyrillic (homoglyph signal)


def _script(ch: str) -> str | None:
    cp = ord(ch)
    if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
        return "latin"
    if 0x0370 <= cp <= 0x03FF or 0x1F00 <= cp <= 0x1FFF:
        return "greek"
    if 0x0400 <= cp <= 0x052F:
        return "cyrillic"
    return None


def strip_accents(text: str) -> str:
    """Remove combining marks (tonos, dialytika, latin accents) after canonical decomposition."""
    decomposed = unicodedata.normalize("NFD", text)
    return unicodedata.normalize("NFC", "".join(c for c in decomposed if unicodedata.category(c) != "Mn"))


def _sanitize(text: str) -> tuple[str, int]:
    removed = 0
    out: list[str] = []
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for ch in text:
        if _is_removed(ch):
            removed += 1
        else:
            out.append(ch)
    cleaned = unicodedata.normalize("NFKC", "".join(out))
    # NFKC can (rarely) surface new format characters; strip them without double counting.
    second = "".join(ch for ch in cleaned if not _is_removed(ch))
    removed += len(cleaned) - len(second)
    return second, removed


def _collapse_spaced(text: str) -> str:
    return _SPACED_RE.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), text)


def _is_latin_letter(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z")


def fold_latin(text: str) -> tuple[str, int]:
    """Casefold, map Greek/Cyrillic confusables to Latin and fold leetspeak (detection view)."""
    folded, _ = _fold_latin_counted(text)
    return folded


def _fold_latin_counted(text: str) -> tuple[tuple[str, int], int]:
    folded = 0
    mixed_tokens = 0
    tokens_out: list[str] = []
    base = strip_accents(text.casefold())
    pos = 0
    for m in _TOKEN_RE.finditer(base):
        tokens_out.append(base[pos:m.start()])
        tok = m.group(0)
        scripts = {_script(c) for c in tok} - {None}
        mixed = len(scripts) > 1
        if mixed or "cyrillic" in scripts:
            mixed_tokens += 1
        # First pass: confusables → Latin.
        stage1: list[str] = []
        for c in tok:
            s = _script(c)
            if s == "cyrillic" and c in _CYRILLIC_TO_LATIN:
                stage1.append(_CYRILLIC_TO_LATIN[c])
                folded += 1
            elif s == "greek" and mixed and c in _GREEK_TO_LATIN:
                stage1.append(_GREEK_TO_LATIN[c])
                folded += 1
            else:
                stage1.append(c)
        # Second pass: leetspeak, only inside Latin words (digit next to a letter, symbol before a letter).
        chars: list[str] = []
        n = len(stage1)
        for i, c in enumerate(stage1):
            prev_c = stage1[i - 1] if i > 0 else ""
            next_c = stage1[i + 1] if i + 1 < n else ""
            if c in _LEET_DIGITS and (_is_latin_letter(prev_c) or _is_latin_letter(next_c)):
                chars.append(_LEET_DIGITS[c])
                folded += 1
            elif c in _LEET_SYMBOLS and _is_latin_letter(next_c):
                chars.append(_LEET_SYMBOLS[c])
                folded += 1
            else:
                chars.append(c)
        tokens_out.append("".join(chars))
        pos = m.end()
    tokens_out.append(base[pos:])
    result = _collapse_spaced("".join(tokens_out))
    return (_MULTISPACE_RE.sub(" ", result), folded), mixed_tokens


def fold_greek(text: str) -> tuple[str, int]:
    """Casefold, strip accents, ς→σ and map Latin/Cyrillic confusables inside Greek words."""
    folded = 0
    base = strip_accents(text.casefold()).replace("ς", "σ")
    tokens_out: list[str] = []
    pos = 0
    for m in _TOKEN_RE.finditer(base):
        tokens_out.append(base[pos:m.start()])
        tok = m.group(0)
        scripts = {_script(c) for c in tok} - {None}
        if "greek" in scripts and len(scripts) > 1:
            chars: list[str] = []
            for c in tok:
                s = _script(c)
                if s == "latin" and c in _LATIN_TO_GREEK:
                    chars.append(_LATIN_TO_GREEK[c])
                    folded += 1
                elif s == "cyrillic" and c in _CYRILLIC_TO_GREEK:
                    chars.append(_CYRILLIC_TO_GREEK[c])
                    folded += 1
                else:
                    chars.append(c)
            tok = "".join(chars)
        tokens_out.append(tok)
        pos = m.end()
    tokens_out.append(base[pos:])
    result = _collapse_spaced("".join(tokens_out))
    return _MULTISPACE_RE.sub(" ", result), folded


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\t")
    return ok / len(s)


def find_base64_segments(text: str, *, max_segments: int = 8) -> tuple[str, ...]:
    """Decode base64 / base64url segments (≥16 chars) that yield printable UTF-8 text with letters."""
    found: list[str] = []
    for m in _B64_RE.finditer(text):
        seg = m.group(0)
        # Pure hex / pure digits / pure letters are rarely base64 payloads; require a mix.
        if seg.isdigit() or seg.isalpha():
            continue
        candidate = seg.replace("-", "+").replace("_", "/")
        candidate += "=" * (-len(candidate.rstrip("=")) % 4) if not candidate.endswith("=") else ""
        try:
            raw = base64.b64decode(candidate, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(decoded) < 6 or _printable_ratio(decoded) < 0.9:
            continue
        if sum(1 for c in decoded if c.isalpha()) < len(decoded) * 0.4:
            continue
        found.append(_sanitize(decoded)[0])
        if len(found) >= max_segments:
            break
    return tuple(found)


def normalize_text(text: str) -> NormalizedText:
    sanitized, removed = _sanitize(text)
    (latin_view, f1), mixed_tokens = _fold_latin_counted(sanitized)
    greek_view, f2 = fold_greek(sanitized)
    decoded = find_base64_segments(sanitized)
    return NormalizedText(
        sanitized=sanitized,
        latin_view=latin_view,
        greek_view=greek_view,
        decoded_segments=decoded,
        removed_chars=removed,
        folded_chars=f1 + f2,
        mixed_script_tokens=mixed_tokens,
    )


def detect_language(text: str) -> Lang:
    """``"el"`` if Greek letters are at least 30% of all letters, else ``"en"`` (default ``"el"``)."""
    greek = latin = 0
    for ch in text:
        if not ch.isalpha():
            continue
        s = _script(ch)
        if s == "greek":
            greek += 1
        else:
            latin += 1
    total = greek + latin
    if total == 0:
        return "el"
    return "el" if greek / total >= 0.30 else "en"
