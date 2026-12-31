"""Grounding / citation check: cited labels must exist, plus a lexical grounding score."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from app.ai.contracts import RetrievedChunk
from app.ai.prompts.system_prompts import REFUSAL_EL, REFUSAL_EN
from app.ai.text_normalize import normalize_text, strip_accents

CITATION_RE = re.compile(r"\[S(\d{1,2})\]")
_TOKEN_RE = re.compile(r"[^\W\d_]{4,}", re.UNICODE)
_PLACEHOLDER_RE = re.compile(r"\[(?:AMKA|AFM|STUDENT_ID|EMAIL|PHONE|IBAN|ID_CARD|PERSON|LINK_REMOVED|S\d{1,2})\]")
# Prefix length used to tolerate Greek/English inflection ("δήλωση" ~ "δηλώσεις").
STEM_LEN = 6

_STOP_RAW = """
αυτο αυτη αυτοσ αυτα αυτεσ αυτουσ αυτων αυτην αυτον αυτου εισαι ειναι ειμαι ειχε εχουν εχει εχετε
οπωσ οποτε οπου οποιο οποια οποιοσ οποιεσ οποιων οτι οταν επισησ επειδη ομωσ αλλα ακομα ακομη ηδη
μπορειτε μπορει μπορουν πρεπει θελετε σασ μασ τουσ στισ στουσ στην στον στοι στο για απο προσ μετα
πριν μεχρι κατα χωρισ μεσω μεσα εκτοσ πανω κατω εδω εκει τωρα παντα ποτε πολυ λιγο καθε ολοι ολεσ
ολα ολων αλλο αλλη αλλοι αλλεσ ιδιο ιδια σχετικα σχετικο σχετικεσ συμφωνα παρακαλω επισησ οσον
αφορα τοτε ετσι μονο μονοσ ειτε ουτε τιποτα κατι καποιο καποια καποιοσ ποιο ποια ποιοσ ποιεσ ποτε
γινεται γινονται υπαρχει υπαρχουν πρεπει δυνατο δυνατη δυνατοτητα πληροφοριεσ πληροφορια
this that these those with from have has had were been being will would should could about into
your yours they them their there here what when where which while also only just more most such
than then very some each other information please answer question department documents official
""".split()
STOPWORDS: frozenset[str] = frozenset(w.replace("ς", "σ") for w in _STOP_RAW)


def _norm(text: str) -> str:
    return strip_accents(normalize_text(text).sanitized.casefold()).replace("ς", "σ")


def content_tokens(text: str) -> list[str]:
    cleaned = _PLACEHOLDER_RE.sub(" ", text)
    return [t for t in _TOKEN_RE.findall(_norm(cleaned)) if t not in STOPWORDS]


def is_refusal(answer: str) -> bool:
    a = re.sub(r"\s+", " ", _norm(answer))
    return any(re.sub(r"\s+", " ", _norm(r)).rstrip(".") in a for r in (REFUSAL_EL, REFUSAL_EN))


@dataclass(slots=True, frozen=True)
class GroundingResult:
    score: float
    cited: tuple[str, ...]
    invalid_citations: tuple[str, ...]
    refusal: bool
    content_tokens: int


def assess_grounding(answer: str, chunks: Sequence[RetrievedChunk]) -> GroundingResult:
    labels = {c.label for c in chunks}
    cited = tuple(dict.fromkeys(f"S{m}" for m in CITATION_RE.findall(answer)))
    invalid = tuple(c for c in cited if c not in labels)
    refusal = is_refusal(answer)
    tokens = content_tokens(answer)
    ctx_stems = {t[:STEM_LEN] for c in chunks for t in content_tokens(c.text)}
    ctx_stems |= {t[:STEM_LEN] for c in chunks for t in content_tokens(c.title)}
    if tokens:
        hits = sum(1 for t in tokens if t[:STEM_LEN] in ctx_stems)
        score = round(hits / len(tokens), 4)
    else:
        score = 1.0
    return GroundingResult(score=score, cited=cited, invalid_citations=invalid, refusal=refusal,
                           content_tokens=len(tokens))
