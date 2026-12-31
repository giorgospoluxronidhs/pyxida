"""spaCy PERSON detection (el/en) with graceful fallback (DESIGN risk 6).

Models are loaded once (``load()``, called from ``DefaultAIEngines.startup`` inside a thread).
If spaCy or a model is missing, ``available`` is False and PII redaction continues regex-only;
the pii_redaction sub-stage then reports ``details["ner"] = "skipped"``.
"""
from __future__ import annotations

import logging
import re
import threading
import unicodedata
from typing import Any, Protocol

from app.ai.contracts import Lang

log = logging.getLogger(__name__)

MODEL_NAMES: dict[str, str] = {"el": "el_core_news_sm", "en": "en_core_web_sm"}
_PERSON_LABELS = {"PERSON", "PER"}

# Domain stoplist: capitalised secretariat vocabulary that el_core_news_sm tends to tag as PERSON.
# Compared after casefold + accent stripping.
_STOPWORDS_RAW = (
    "γραμματεια", "γραμματειας", "τμημα", "τμηματος", "πανεπιστημιο", "πανεπιστημιου", "πληροφορικης",
    "σχολη", "σχολης", "κοσμητεια", "πρυτανεια", "συγκλητος", "συνελευση", "επιτροπη", "κανονισμος",
    "κανονισμου", "σπουδων", "προπτυχιακων", "μεταπτυχιακων", "erasmus", "εψπε", "επψε", "ψηφιακων",
    "επιστημων", "ελληνικο", "ελληνικου", "δηλωση", "δηλωσεις", "μαθηματων", "πτυχιακη", "εργασια",
    "πρακτικη", "ασκηση", "εξεταστικη", "ιανουαριου", "φεβρουαριου", "μαρτιου", "απριλιου", "μαιου",
    "ιουνιου", "ιουλιου", "αυγουστου", "σεπτεμβριου", "οκτωβριου", "νοεμβριου", "δεκεμβριου",
    "δευτερα", "τριτη", "τεταρτη", "πεμπτη", "παρασκευη", "σαββατο", "κυριακη", "ects", "gdpr",
    "υποτροφιες", "μετεγγραφες", "βεβαιωσεις", "πιστοποιητικα", "eclass", "e-class", "secretariat",
    "department", "university", "informatics", "registry", "office", "dean", "faculty", "student",
    "students", "staff", "admin", "dear", "hello", "assistant", "κυριε", "κυρια", "αγαπητε", "αγαπητη",
)


def _fold(s: str) -> str:
    decomposed = unicodedata.normalize("NFD", s.casefold())
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn").replace("ς", "σ")


STOPLIST: frozenset[str] = frozenset(_fold(w) for w in _STOPWORDS_RAW)
_NAME_TOKEN_RE = re.compile(r"^[^\W\d_][^\W\d_'’.-]*(?:[-'’][^\W\d_]+)*\.?$", re.UNICODE)


class NERBackend(Protocol):
    @property
    def available(self) -> bool: ...
    def persons(self, text: str, lang: Lang) -> list[tuple[int, int]]: ...


class NullNER:
    available = False

    def persons(self, text: str, lang: Lang) -> list[tuple[int, int]]:
        return []


def is_plausible_person(span_text: str) -> bool:
    """≥2 capitalised alphabetic tokens, none in the domain stoplist, no digits/placeholders."""
    if "[" in span_text or "]" in span_text or any(c.isdigit() for c in span_text):
        return False
    tokens = span_text.split()
    if len(tokens) < 2 or len(tokens) > 5:
        return False
    for tok in tokens:
        if not _NAME_TOKEN_RE.match(tok):
            return False
        if not tok[0].isupper():
            return False
        if _fold(tok.strip(".")) in STOPLIST:
            return False
        if tok.isupper() and len(tok) > 2:   # acronyms such as ΕΠΨΕ, GDPR
            return False
    return True


class SpacyNER:
    """Lazy, thread-safe holder of the el/en spaCy pipelines (NER only)."""

    def __init__(self, model_names: dict[str, str] | None = None) -> None:
        self._names = dict(model_names or MODEL_NAMES)
        self._models: dict[str, Any] = {}
        self._lock = threading.Lock()
        self._loaded = False
        self._failed: dict[str, str] = {}

    @property
    def available(self) -> bool:
        return bool(self._models)

    @property
    def load_errors(self) -> dict[str, str]:
        return dict(self._failed)

    def load(self) -> bool:
        with self._lock:
            if self._loaded:
                return self.available
            try:
                import spacy  # noqa: PLC0415 (heavy import, startup only)
            except Exception as exc:  # noqa: BLE001
                log.warning("spaCy unavailable, NER disabled: %s", type(exc).__name__)
                self._failed = {k: "spacy_import_failed" for k in self._names}
                self._loaded = True
                return False
            for lang, name in self._names.items():
                try:
                    self._models[lang] = spacy.load(
                        name, exclude=["parser", "lemmatizer", "attribute_ruler", "tagger", "morphologizer",
                                       "senter", "textcat"],
                    )
                except Exception as exc:  # noqa: BLE001
                    log.warning("spaCy model %s could not be loaded: %s", name, type(exc).__name__)
                    self._failed[lang] = type(exc).__name__
            self._loaded = True
            return self.available

    def persons(self, text: str, lang: Lang) -> list[tuple[int, int]]:
        if not self._loaded:
            self.load()
        nlp = self._models.get(lang) or next(iter(self._models.values()), None)
        if nlp is None or not text.strip():
            return []
        doc = nlp(text)
        spans: list[tuple[int, int]] = []
        for ent in doc.ents:
            if ent.label_ not in _PERSON_LABELS:
                continue
            start, end = ent.start_char, ent.end_char
            # Trim trailing punctuation that spaCy sometimes includes.
            while end > start and not text[end - 1].isalpha() and text[end - 1] != ".":
                end -= 1
            if is_plausible_person(text[start:end]):
                spans.append((start, end))
        return spans
