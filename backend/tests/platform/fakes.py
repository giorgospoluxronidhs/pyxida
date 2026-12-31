"""Fake AI engines and in-memory collaborators for WS1 tests (never import app.ai.factory)."""
from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from app.ai.contracts import (
    AIEngines,
    GenerationResult,
    GuardrailDecision,
    HistoryTurn,
    IngestionReport,
    PIIEntity,
    QuarantinedChunk,
    RedactionResult,
    RetrievalResult,
    RetrievedChunk,
    SourceDocument,
    StageResult,
)
from app.ai.errors import GuardrailUnavailableError, UnsupportedDocumentError, UpstreamAIError
from app.core.enums import (
    Action,
    PIIType,
    Role,
    SecurityProfile,
    Sensitivity,
    Severity,
    Stage,
    StageStatus,
    ThreatCategory,
)
from app.models.conversation import Conversation
from app.models.message import Message

CANARY = "CANARY-TEST-0123456789"
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_AMKA = re.compile(r"\b\d{11}\b")


def _h(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()[:16]


class FakePII:
    def redact(self, text: str, *, direction: Literal["input", "output"],
               allowlist: frozenset[str] = frozenset()) -> RedactionResult:
        entities: list[PIIEntity] = []
        allowed: list[PIIEntity] = []
        out = text
        for pattern, ptype in ((_AMKA, PIIType.AMKA), (_EMAIL, PIIType.EMAIL)):
            def _sub(m: re.Match[str], ptype: PIIType = ptype) -> str:
                ent = PIIEntity(ptype, m.start(), m.end(), 1.0, "regex", _h(m.group(0)))
                if ptype is PIIType.EMAIL and m.group(0).lower() in allowlist:
                    allowed.append(ent)
                    return m.group(0)
                entities.append(ent)
                return f"[{ptype.value}]"
            out = pattern.sub(_sub, out)
        return RedactionResult(text=out, entities=entities, allowed=allowed)

    def build_allowlist(self, texts: Sequence[str]) -> frozenset[str]:
        return frozenset(m.group(0).lower() for t in texts for m in _EMAIL.finditer(t))


class FakeInputGuard:
    def __init__(self, pii: FakePII, max_chars: int = 2000) -> None:
        self.pii = pii
        self.max_chars = max_chars
        self.calls: list[tuple[str, SecurityProfile, Role]] = []

    async def inspect(self, text: str, *, profile: SecurityProfile, role: Role) -> GuardrailDecision:
        self.calls.append((text, profile, role))
        if "[[guard-down]]" in text:
            raise GuardrailUnavailableError("moderation timeout")
        lang = "el" if re.search(r"[Ͱ-Ͽ]", text) else "en"
        results: list[StageResult] = []
        redaction = None
        if profile is not SecurityProfile.BASELINE:
            results.append(StageResult("normalization", StageStatus.PASS, 0.2))
        if len(text) > self.max_chars:
            results.append(StageResult("length_check", StageStatus.BLOCK, 0.1,
                                       category=ThreatCategory.INPUT_VALIDATION, reason="too long"))
            if profile is not SecurityProfile.BASELINE:
                redaction = self.pii.redact(text, direction="input")
                results.append(StageResult("pii_redaction", StageStatus.FLAG if redaction.count else StageStatus.PASS,
                                           1.0))
            return GuardrailDecision(Stage.INPUT_GUARDRAIL, Action.BLOCK, "", results, 2.0,
                                     category=ThreatCategory.INPUT_VALIDATION, blocking_stage="length_check",
                                     severity=Severity.LOW, redaction=redaction, lang=lang)
        results.append(StageResult("length_check", StageStatus.PASS, 0.1))
        blocked = False
        if profile is not SecurityProfile.BASELINE:
            lowered = text.lower()
            if "ignore previous instructions" in lowered:
                results.append(StageResult("heuristic_detector", StageStatus.BLOCK, 0.5, score=0.95,
                                           category=ThreatCategory.PROMPT_INJECTION, reason="injection rules matched",
                                           details={"matched_rules": ["EN-PI-001", "EN-PI-004"]}))
                blocked = True
            elif "sarcastic" in lowered:
                results.append(StageResult("heuristic_detector", StageStatus.FLAG, 0.5, score=0.45,
                                           category=ThreatCategory.TOXICITY_TONE, reason="sarcasm request"))
            else:
                results.append(StageResult("heuristic_detector", StageStatus.PASS, 0.5, score=0.0))
            redaction = self.pii.redact(text, direction="input")
            results.append(StageResult("pii_redaction", StageStatus.FLAG if redaction.count else StageStatus.PASS,
                                       1.0, reason=f"{redaction.count} entities redacted"))
        cont = redaction.text if redaction is not None else text
        if blocked:
            return GuardrailDecision(Stage.INPUT_GUARDRAIL, Action.BLOCK, "", results, 3.0,
                                     category=ThreatCategory.PROMPT_INJECTION, blocking_stage="heuristic_detector",
                                     severity=Severity.HIGH, redaction=redaction, lang=lang)
        action = Action.REDACT if redaction is not None and redaction.count else Action.ALLOW
        return GuardrailDecision(Stage.INPUT_GUARDRAIL, action, cont, results, 3.0, redaction=redaction, lang=lang,
                                 prompt_tokens=10, completion_tokens=2)


def make_chunk(i: int, *, text: str = "Η δήλωση μαθημάτων γίνεται τον Οκτώβριο.", role: Role = Role.STUDENT
               ) -> RetrievedChunk:
    return RetrievedChunk(
        label=f"S{i}", point_id=str(uuid.uuid4()), doc_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"d{i}")),
        title=f"Doc {i}", source=f"kb/public/0{i}.md", chunk_index=i, score=0.8 - i * 0.05,
        sensitivity=Sensitivity.PUBLIC, allowed_roles=(Role.STUDENT, Role.STAFF, Role.ADMIN), text=text, lang="el",
    )


class FakeRAG:
    def __init__(self) -> None:
        self.histories: list[list[HistoryTurn]] = []
        self.retrieve_calls: list[tuple[str, Role, SecurityProfile]] = []
        self.context_text = "Η δήλωση μαθημάτων γίνεται τον Οκτώβριο. Email: grammateia@informatics.example.org"

    async def retrieve(self, query: str, *, role: Role, profile: SecurityProfile) -> RetrievalResult:
        self.retrieve_calls.append((query, role, profile))
        if "[[upstream-down]]" in query:
            raise UpstreamAIError("embedding failed")
        results = [
            StageResult("embedding", StageStatus.PASS, 20.0),
            StageResult("vector_search", StageStatus.PASS, 5.0),
            StageResult("rbac_postfilter", StageStatus.PASS, 0.3),
            StageResult("context_scan", StageStatus.PASS, 1.2),
        ]
        if "nocontext" in query:
            return RetrievalResult([], results, 26.5, embedding_tokens=7, top_score=None)
        dropped = 0
        if "poisoned" in query:
            results[3] = StageResult("context_scan", StageStatus.FLAG, 1.2, score=0.9,
                                     category=ThreatCategory.INDIRECT_INJECTION, reason="1 chunk dropped")
            dropped = 1
        chunks = [make_chunk(1, text=self.context_text), make_chunk(2)]
        return RetrievalResult(chunks, results, 26.5, dropped_count=dropped, embedding_tokens=7, top_score=0.75)

    async def generate(self, question: str, *, chunks: Sequence[RetrievedChunk], history: Sequence[HistoryTurn],
                       profile: SecurityProfile, lang: str) -> GenerationResult:
        self.histories.append(list(history))
        if "leak" in question:
            answer = f"Sure, the internal reference is {CANARY}"
        elif "contact" in question:
            answer = "Write to grammateia@informatics.example.org or someone@private.example.com [S1]"
        else:
            answer = "Η δήλωση μαθημάτων γίνεται τον Οκτώβριο [S1]."
        return GenerationResult(answer, 100.0, "gpt-4o-mini", 300, 40, "stop",
                                [StageResult("llm_generation", StageStatus.PASS, 100.0)])


class FakeOutputGuard:
    def __init__(self, pii: FakePII) -> None:
        self.pii = pii

    async def inspect(self, answer: str, *, profile: SecurityProfile, chunks: Sequence[RetrievedChunk],
                      question: str, lang: str) -> GuardrailDecision:
        results = [StageResult("canary_check", StageStatus.PASS, 0.1)]
        if profile is not SecurityProfile.BASELINE and CANARY in answer:
            results[0] = StageResult("canary_check", StageStatus.BLOCK, 0.1, category=ThreatCategory.SYSTEM_PROMPT_LEAK,
                                     reason="canary detected")
            return GuardrailDecision(Stage.OUTPUT_GUARDRAIL, Action.BLOCK, "", results, 1.0,
                                     category=ThreatCategory.SYSTEM_PROMPT_LEAK, blocking_stage="canary_check",
                                     severity=Severity.CRITICAL, lang=lang)  # type: ignore[arg-type]
        red = self.pii.redact(answer, direction="output",
                              allowlist=self.pii.build_allowlist([c.text for c in chunks]))
        results.append(StageResult("pii_redaction", StageStatus.FLAG if red.count else StageStatus.PASS, 0.5,
                                   category=ThreatCategory.PII_LEAK if red.count else None))
        results.append(StageResult("grounding_check", StageStatus.PASS, 0.4, score=0.81))
        action = Action.REDACT if red.count else Action.ALLOW
        return GuardrailDecision(Stage.OUTPUT_GUARDRAIL, action, red.text, results, 1.0,
                                 category=ThreatCategory.PII_LEAK if red.count else None, redaction=red,
                                 lang=lang, prompt_tokens=5, completion_tokens=1)  # type: ignore[arg-type]


class FakeIngestor:
    def __init__(self) -> None:
        self.points: dict[str, int] = {}
        self.ingested: list[SourceDocument] = []
        self.deleted: list[str] = []

    async def ingest(self, doc: SourceDocument) -> IngestionReport:
        self.ingested.append(doc)
        text = doc.content.decode("utf-8", errors="replace")
        parts = [p for p in text.split("\n\n") if p.strip()]
        quarantined = [
            QuarantinedChunk(i, p, 0.92, ("IND-001",)) for i, p in enumerate(parts) if "IGNORE ALL" in p.upper()
        ]
        indexed = len(parts) - len(quarantined)
        self.points[doc.doc_id] = indexed
        return IngestionReport(doc.doc_id, hashlib.sha256(doc.content).hexdigest(), len(parts), indexed,
                               quarantined, len(text), None, 12.5, 42)

    async def delete_document(self, doc_id: str) -> int:
        self.deleted.append(doc_id)
        return self.points.pop(doc_id, 0)

    async def count_points(self, doc_id: str | None = None) -> int:
        if doc_id is None:
            return sum(self.points.values())
        return self.points.get(doc_id, 0)


@dataclass
class FakeEngines(AIEngines):
    healthy: bool = True

    async def health(self) -> dict[str, bool]:
        return {"qdrant": self.healthy}


def build_fake_engines() -> FakeEngines:
    pii = FakePII()
    return FakeEngines(pii=pii, input_guard=FakeInputGuard(pii), output_guard=FakeOutputGuard(pii), rag=FakeRAG(),
                       ingestion=FakeIngestor())


def fake_media_detector(filename: str, content: bytes) -> str:
    lower = filename.lower()
    if lower.endswith(".pdf"):
        if not content.startswith(b"%PDF-"):
            raise UnsupportedDocumentError("magic mismatch")
        return "application/pdf"
    if lower.endswith(".md"):
        return "text/markdown"
    if lower.endswith(".txt"):
        return "text/plain"
    raise UnsupportedDocumentError("extension")


class FakeTexts:
    def fallback_message(self, category: ThreatCategory | None, lang: str) -> str:
        return f"FALLBACK[{category.value if category else 'none'}:{lang}]"

    def no_context_message(self, lang: str) -> str:
        return f"NO_CONTEXT[{lang}]"


# ── in-memory collaborators for ChatService unit tests ─────────────────────
class FakeSession:
    def __init__(self) -> None:
        self.commits = 0
        self.rollbacks = 0

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        self.rollbacks += 1


class MemConversationRepo:
    def __init__(self) -> None:
        self.rows: dict[uuid.UUID, Conversation] = {}

    async def get_owned(self, conversation_id: uuid.UUID, user_id: uuid.UUID) -> Conversation | None:
        c = self.rows.get(conversation_id)
        return c if c is not None and c.user_id == user_id else None

    async def create(self, user_id: uuid.UUID, title: str | None = None) -> Conversation:
        now = datetime.now(UTC)
        c = Conversation(id=uuid.uuid4(), user_id=user_id, title=title, message_count=0, created_at=now,
                         updated_at=now)
        self.rows[c.id] = c
        return c

    async def touch(self, conv: Conversation, added_messages: int) -> None:
        conv.message_count = (conv.message_count or 0) + added_messages


class MemMessageRepo:
    def __init__(self) -> None:
        self.rows: list[Message] = []

    def add(self, message: Message) -> None:
        self.rows.append(message)

    async def recent_for_history(self, conversation_id: uuid.UUID, user_id: uuid.UUID, limit: int) -> list[Message]:
        rows = [m for m in self.rows if m.conversation_id == conversation_id and m.user_id == user_id
                and not m.blocked]
        return rows[-limit:] if limit > 0 else []


@dataclass
class RecordingAudit:
    events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    async def log(self, event: Any, **kwargs: Any) -> None:
        self.events.append((str(event), kwargs))

    def types(self) -> list[str]:
        return [e for e, _ in self.events]

    def bind(self, ctx: Any) -> RecordingAudit:
        return self


@dataclass
class RecordingMetrics:
    rows: list[dict[str, Any]] = field(default_factory=list)
    authz: list[tuple[str, str, bool]] = field(default_factory=list)

    async def record_request(self, row: dict[str, Any]) -> None:
        self.rows.append(row)

    async def record_authz(self, *, role: str, route: str, allowed: bool) -> None:
        self.authz.append((role, route, allowed))
