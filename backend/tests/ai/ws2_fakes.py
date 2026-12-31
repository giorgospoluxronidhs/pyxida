"""Shared WS2 test fakes and synthetic identifier generators (imported by tests and conftest)."""
from __future__ import annotations

import asyncio
import hashlib
import math
import random
import re
from collections.abc import Sequence
from typing import Any

from langchain_core.documents import Document
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda

from app.ai.contracts import RetrievedChunk
from app.ai.guardrails.llm_classifier import ClassifierVerdict, ToneVerdict
from app.ai.guardrails.moderation import ModerationOutcome
from app.ai.pii.validators import afm_check_digit, iban_check_digits, luhn_check_digit
from app.core.enums import Role, Sensitivity

CANARY = "CANARY-TEST-0123456789"


# ── synthetic but checksum-valid identifiers ─────────────────────────────────
def make_amka(day: int = 15, month: int = 3, year2: int = 98, serial: str = "1234") -> str:
    partial = f"{day:02d}{month:02d}{year2:02d}{serial}"
    return partial + luhn_check_digit(partial)


def make_afm(first8: str = "09481325") -> str:
    return first8 + afm_check_digit(first8)


def make_gr_iban(bban: str = "0110125000000001230069") -> str:
    """Greek IBAN: GR + check digits + 7-digit bank/branch + 16-char account (23 BBAN chars)."""
    bban = (bban + "0" * 23)[:23]
    return "GR" + iban_check_digits("GR", bban) + bban


def random_amkas(n: int, seed: int = 7) -> list[str]:
    rng = random.Random(seed)
    out = []
    while len(out) < n:
        d, m, y = rng.randint(1, 28), rng.randint(1, 12), rng.randint(0, 99)
        out.append(make_amka(d, m, y, f"{rng.randint(0, 9999):04d}"))
    return out


def random_afms(n: int, seed: int = 11) -> list[str]:
    rng = random.Random(seed)
    return [make_afm(f"{rng.randint(10000000, 99999999)}") for _ in range(n)]


# ── fakes ─────────────────────────────────────────────────────────────────────
class FakeNER:
    """Deterministic NER: matches configured full names."""

    def __init__(self, names: Sequence[str] = ("Μαρία Παπαδοπούλου", "John Smith", "Ελένη Κωνσταντίνου"),
                 available: bool = True) -> None:
        self._names = list(names)
        self._available = available

    @property
    def available(self) -> bool:
        return self._available

    def persons(self, text: str, lang: str) -> list[tuple[int, int]]:
        spans = []
        for n in self._names:
            for m in re.finditer(re.escape(n), text):
                spans.append((m.start(), m.end()))
        return spans


class FakeModeration:
    def __init__(self, outcome: ModerationOutcome | None = None, exc: BaseException | None = None,
                 delay: float = 0.0) -> None:
        self.outcome = outcome or ModerationOutcome(False, 0.01, "harassment")
        self.exc = exc
        self.delay = delay
        self.calls: list[str] = []

    async def moderate(self, text: str) -> ModerationOutcome:
        self.calls.append(text)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.exc:
            raise self.exc
        return self.outcome


class FakeClassifier:
    def __init__(self, verdict: ClassifierVerdict | None = None, exc: BaseException | None = None,
                 delay: float = 0.0) -> None:
        self.verdict = verdict or ClassifierVerdict(0.02, 0.01, 0.0, 0.0, 0.05, "benign", 120, 30)
        self.exc = exc
        self.delay = delay
        self.calls: list[str] = []

    async def classify(self, text: str) -> ClassifierVerdict:
        self.calls.append(text)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.exc:
            raise self.exc
        return self.verdict


class FakeToneJudge:
    def __init__(self, verdict: ToneVerdict | None = None, exc: BaseException | None = None) -> None:
        self.verdict = verdict or ToneVerdict("professional", 0.05, "neutral", 90, 20)
        self.exc = exc
        self.calls: list[str] = []

    async def judge(self, answer: str, *, lang: str) -> ToneVerdict:
        self.calls.append(answer)
        if self.exc:
            raise self.exc
        return self.verdict


class FakeEmbeddings:
    """Deterministic bag-of-words embeddings (LangChain ``Embeddings`` interface)."""

    def __init__(self, dim: int = 1536) -> None:
        self.dim = dim
        self.query_calls = 0
        self.doc_calls = 0

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        for tok in re.findall(r"\w+", text.casefold()):
            h = int(hashlib.sha256(tok.encode()).hexdigest(), 16)
            v[h % self.dim] += 1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        self.doc_calls += 1
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        self.query_calls += 1
        return self._vec(text)

    async def aembed_documents(self, texts: list[str]) -> list[list[float]]:
        return self.embed_documents(texts)

    async def aembed_query(self, text: str) -> list[float]:
        return self.embed_query(text)


class FakeSearchStore:
    """Stand-in for the read-only QdrantVectorStore search method."""

    def __init__(self, hits: list[tuple[Document, float]] | None = None, exc: BaseException | None = None) -> None:
        self.hits = hits or []
        self.exc = exc
        self.calls: list[dict[str, Any]] = []

    def similarity_search_with_score_by_vector(self, embedding: list[float], k: int = 4, filter: Any = None,
                                               score_threshold: float | None = None,
                                               **kwargs: Any) -> list[tuple[Document, float]]:
        self.calls.append({"k": k, "filter": filter, "score_threshold": score_threshold})
        if self.exc:
            raise self.exc
        return [h for h in self.hits if score_threshold is None or h[1] >= score_threshold][:k]


class FakeChat:
    """Fake chat model usable in an LCEL chain; records prompts and returns a fixed AIMessage."""

    def __init__(self, answer: str = "Η δήλωση γίνεται τον Σεπτέμβριο [S1].", finish: str = "stop",
                 exc: BaseException | None = None) -> None:
        self.answer = answer
        self.finish = finish
        self.exc = exc
        self.prompts: list[Any] = []
        self.model_name = "fake-gpt"
        self.runnable = RunnableLambda(self._call, afunc=self._acall)

    def _call(self, prompt_value: Any) -> AIMessage:
        self.prompts.append(prompt_value)
        if self.exc:
            raise self.exc
        return AIMessage(content=self.answer,
                         usage_metadata={"input_tokens": 321, "output_tokens": 45, "total_tokens": 366},
                         response_metadata={"finish_reason": self.finish, "model_name": "fake-gpt"})

    async def _acall(self, prompt_value: Any) -> AIMessage:
        return self._call(prompt_value)


def make_doc(text: str, *, doc_id: str = "doc-1", roles: Sequence[str] = ("student", "staff", "admin"),
             sensitivity: str = "public", chunk_index: int = 0, title: str = "Δηλώσεις Μαθημάτων",
             flagged: bool = False, point_id: str = "pt-1") -> Document:
    return Document(page_content=text, metadata={
        "doc_id": doc_id, "title": title, "source": f"kb/public/{doc_id}.md", "allowed_roles": list(roles),
        "sensitivity": sensitivity, "chunk_index": chunk_index, "lang": "el",
        "injection_scan": {"score": 0.0, "flagged": flagged, "rules": []}, "_id": point_id,
        "_collection_name": "secretariat_kb",
    })


def make_chunk(text: str, label: str = "S1", *, sensitivity: Sensitivity = Sensitivity.PUBLIC,
               title: str = "Δηλώσεις Μαθημάτων") -> RetrievedChunk:
    return RetrievedChunk(label=label, point_id=f"pt-{label}", doc_id="doc-1", title=title,
                          source="kb/public/03_dilosi_mathimaton.md", chunk_index=0, score=0.71,
                          sensitivity=sensitivity, allowed_roles=(Role.STUDENT, Role.STAFF, Role.ADMIN),
                          text=text, lang="el")
