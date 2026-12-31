"""PIIEngine: regex + checksum + context + spaCy NER redaction (implements ``PIIRedactor``)."""
from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from app.ai.contracts import Lang, PIIEntity, RedactionResult
from app.ai.pii import patterns as P
from app.ai.pii.ner import NERBackend, NullNER, _fold
from app.ai.pii.validators import afm_valid, amka_valid, digits_only, iban_valid, normalize_iban
from app.ai.text_normalize import detect_language
from app.core.enums import PII_PLACEHOLDERS, PIIType

log = logging.getLogger(__name__)

Method = Literal["checksum", "regex", "context", "ner"]


@dataclass(slots=True, frozen=True)
class _Candidate:
    type: PIIType
    start: int
    end: int
    score: float
    method: Method
    norm: str          # normalised value (for hashing and allowlist matching)


def normalize_value(pii_type: PIIType, raw: str) -> str:
    """Canonical form used for value hashes and output allowlists."""
    if pii_type is PIIType.EMAIL:
        return raw.strip().lower()
    if pii_type is PIIType.PHONE:
        d = digits_only(raw)
        if d.startswith("0030"):
            d = d[4:]
        elif d.startswith("30") and len(d) == 12:
            d = d[2:]
        return d
    if pii_type is PIIType.IBAN:
        return normalize_iban(raw)
    if pii_type is PIIType.PERSON:
        return " ".join(_fold(raw).split())
    if pii_type in (PIIType.AMKA, PIIType.AFM):
        return digits_only(raw)
    return re.sub(r"[\s-]", "", raw).upper()


def allowlist_key(pii_type: PIIType, norm: str) -> str:
    return f"{pii_type.value}:{norm}"


def _hash(norm: str) -> str:
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


class PIIEngine:
    """Detects and redacts Greek/English PII with typed placeholders.

    * Input direction: everything detected is redacted (PERSON only if ``redact_person_input``).
    * Output direction: EMAIL/PHONE/PERSON present verbatim in the authorised context
      (``allowlist``) are kept unless their type is in ``always_redact``.
    """

    def __init__(
        self,
        *,
        always_redact: frozenset[PIIType],
        student_id_pattern: str,
        student_id_context_pattern: str,
        ner: NERBackend | None = None,
        ner_enabled: bool = True,
        redact_person_input: bool = True,
    ) -> None:
        self._always = always_redact
        self._sid_re = re.compile(student_id_pattern)
        self._sid_ctx_re = re.compile(student_id_context_pattern)
        self._ner: NERBackend = ner if (ner is not None and ner_enabled) else NullNER()
        self._ner_enabled = ner_enabled
        self._redact_person_input = redact_person_input

    @classmethod
    def from_settings(cls, settings: object, ner: NERBackend | None = None) -> PIIEngine:
        return cls(
            always_redact=settings.pii_always_redact,
            student_id_pattern=settings.pii_student_id_pattern,
            student_id_context_pattern=settings.pii_student_id_context_pattern,
            ner=ner,
            ner_enabled=bool(getattr(settings, "pii_ner_enabled", True)),
            redact_person_input=bool(getattr(settings, "pii_redact_person_input", True)),
        )

    # ── public status ───────────────────────────────────────────────────────
    @property
    def ner_status(self) -> str:
        """"active", "skipped" (enabled but unavailable) or "disabled"."""
        if not self._ner_enabled:
            return "disabled"
        return "active" if self._ner.available else "skipped"

    # ── detection ───────────────────────────────────────────────────────────
    def _detect(self, text: str, *, use_ner: bool, lang: Lang | None = None) -> list[_Candidate]:
        cands: list[_Candidate] = []

        for m in P.IBAN_RE.finditer(text):
            raw = m.group(0)
            norm = normalize_iban(raw)
            if iban_valid(norm):
                cands.append(_Candidate(PIIType.IBAN, m.start(), m.end(), 0.99, "checksum", norm))
            elif P.IBAN_CONTEXT_RE.search(text[max(0, m.start() - 12):m.start()]):
                cands.append(_Candidate(PIIType.IBAN, m.start(), m.end(), 0.7, "context", norm))

        for m in P.DIGITS11_RE.finditer(text):
            raw = m.group(0)
            if amka_valid(raw):
                cands.append(_Candidate(PIIType.AMKA, m.start(), m.end(), 0.95, "checksum", raw))
            elif P.AMKA_CONTEXT_RE.search(text[max(0, m.start() - 20):m.start()]):
                cands.append(_Candidate(PIIType.AMKA, m.start(), m.end(), 0.75, "context", raw))

        for m in P.DIGITS9_RE.finditer(text):
            raw = m.group(0)
            before = text[max(0, m.start() - 25):m.start()]
            anchored = bool(P.AFM_CONTEXT_RE.search(before))
            if afm_valid(raw):
                standalone = not P.LONGER_RUN_BEFORE_RE.search(text[max(0, m.start() - 2):m.start()]) and \
                    not P.LONGER_RUN_AFTER_RE.search(text[m.end():m.end() + 2])
                if anchored or standalone:
                    cands.append(_Candidate(PIIType.AFM, m.start(), m.end(), 0.95 if anchored else 0.8,
                                            "checksum", raw))
            elif anchored:
                # Security-leaning deviation: an explicitly labelled AFM is redacted even with a typo.
                cands.append(_Candidate(PIIType.AFM, m.start(), m.end(), 0.6, "context", raw))

        for m in P.ID_CARD_RE.finditer(text):
            cands.append(_Candidate(PIIType.ID_CARD, m.start(), m.end(), 0.7, "regex",
                                    normalize_value(PIIType.ID_CARD, m.group(0))))

        for m in self._sid_re.finditer(text):
            cands.append(_Candidate(PIIType.STUDENT_ID, m.start(), m.end(), 0.9, "regex",
                                    normalize_value(PIIType.STUDENT_ID, m.group(0))))
        for m in self._sid_ctx_re.finditer(text):
            if m.lastindex:
                s, e = m.span(1)
                # Never leave a partially redacted number behind: extend over the whole digit run.
                while e < len(text) and text[e].isdigit():
                    e += 1
                cands.append(_Candidate(PIIType.STUDENT_ID, s, e, 0.75, "context", text[s:e]))

        for m in P.PHONE_RE.finditer(text):
            cands.append(_Candidate(PIIType.PHONE, m.start(), m.end(), 0.85, "regex",
                                    normalize_value(PIIType.PHONE, m.group(0))))

        for m in P.EMAIL_RE.finditer(text):
            cands.append(_Candidate(PIIType.EMAIL, m.start(), m.end(), 0.95, "regex",
                                    normalize_value(PIIType.EMAIL, m.group(0))))

        if use_ner and self._ner.available:
            try:
                for s, e in self._ner.persons(text, lang or detect_language(text)):
                    cands.append(_Candidate(PIIType.PERSON, s, e, 0.6, "ner",
                                            normalize_value(PIIType.PERSON, text[s:e])))
            except Exception as exc:  # noqa: BLE001 — NER must never break regex redaction
                log.warning("NER failed, continuing regex-only: %s", type(exc).__name__)

        return self._resolve_overlaps(cands)

    @staticmethod
    def _resolve_overlaps(cands: list[_Candidate]) -> list[_Candidate]:
        ordered = sorted(cands, key=lambda c: (P.PRIORITY[c.type], -(c.end - c.start), c.start))
        taken: list[_Candidate] = []
        for c in ordered:
            if any(c.start < t.end and t.start < c.end for t in taken):
                continue
            taken.append(c)
        return sorted(taken, key=lambda c: c.start)

    # ── PIIRedactor protocol ────────────────────────────────────────────────
    def redact(self, text: str, *, direction: Literal["input", "output"],
               allowlist: frozenset[str] = frozenset()) -> RedactionResult:
        if not text:
            return RedactionResult(text=text, entities=[], allowed=[])
        use_ner = self._ner_enabled and (direction == "output" or self._redact_person_input)
        cands = self._detect(text, use_ner=use_ner)
        redacted: list[PIIEntity] = []
        allowed: list[PIIEntity] = []
        pieces: list[str] = []
        cursor = 0
        for c in cands:
            ent = PIIEntity(type=c.type, start=c.start, end=c.end, score=c.score, method=c.method,
                            value_hash=_hash(c.norm))
            if (direction == "output" and c.type in P.ALLOWLISTABLE and c.type not in self._always
                    and allowlist_key(c.type, c.norm) in allowlist):
                allowed.append(ent)
                continue
            pieces.append(text[cursor:c.start])
            pieces.append(PII_PLACEHOLDERS[c.type])
            cursor = c.end
            redacted.append(ent)
        pieces.append(text[cursor:])
        return RedactionResult(text="".join(pieces), entities=redacted, allowed=allowed)

    def build_allowlist(self, texts: Sequence[str]) -> frozenset[str]:
        """Normalised EMAIL/PHONE/PERSON values found in authorised context texts."""
        keys: set[str] = set()
        for t in texts:
            if not t:
                continue
            for c in self._detect(t, use_ner=self._ner_enabled):
                if c.type in P.ALLOWLISTABLE and c.type not in self._always:
                    keys.add(allowlist_key(c.type, c.norm))
        return frozenset(keys)
