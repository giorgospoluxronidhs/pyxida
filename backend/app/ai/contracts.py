from __future__ import annotations
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, Sequence
from app.core.enums import (Action, MessageRole, PIIType, Role, SecurityProfile, Sensitivity,
                            Severity, Stage, StageStatus, ThreatCategory)

Lang = Literal["el", "en"]
MediaType = Literal["text/plain", "text/markdown", "application/pdf"]
KB_DOC_NAMESPACE = uuid.UUID("6f1c2a52-0d0e-4b8a-9a43-5e0f3b8b9c11")
POINT_NAMESPACE = uuid.UUID("0b7e3c1d-58a2-4f4e-8d61-2c9a7f5e1a30")

@dataclass(slots=True)
class StageResult:
    name: str                                   # sub-stage id (section 6.5)
    status: StageStatus
    latency_ms: float
    score: float | None = None                  # 0..1 risk score if applicable
    category: ThreatCategory | None = None
    reason: str | None = None                   # short, safe; never raw user text, secrets, canary
    details: dict[str, Any] = field(default_factory=dict)   # JSON-safe, sanitized (e.g. matched_rules)

@dataclass(slots=True, frozen=True)
class PIIEntity:
    type: PIIType
    start: int
    end: int
    score: float
    method: Literal["checksum", "regex", "context", "ner"]
    value_hash: str                             # sha256(normalized value).hexdigest()[:16]; never raw

@dataclass(slots=True)
class RedactionResult:
    text: str                                   # redacted text with typed placeholders
    entities: list[PIIEntity]                   # redacted
    allowed: list[PIIEntity] = field(default_factory=list)  # found but allowlisted (output only)
    @property
    def count(self) -> int:
        return len(self.entities)
    def counts_by_type(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self.entities:
            out[e.type.value] = out.get(e.type.value, 0) + 1
        return out

@dataclass(slots=True)
class GuardrailDecision:
    stage: Stage                                # INPUT_GUARDRAIL or OUTPUT_GUARDRAIL
    action: Action
    text: str                                   # sanitized+redacted text to continue with ("" if blocked w/o redaction)
    results: list[StageResult]
    latency_ms: float
    category: ThreatCategory | None = None      # blocking (or primary flagged) category
    blocking_stage: str | None = None
    severity: Severity | None = None
    redaction: RedactionResult | None = None    # input: ALWAYS computed when PII enabled, even if blocked earlier
    lang: Lang = "el"
    prompt_tokens: int = 0                      # guard-model tokens (classifier/judge)
    completion_tokens: int = 0
    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK

@dataclass(slots=True, frozen=True)
class RetrievedChunk:
    label: str                                  # "S1".."Sn" assigned after all filters, rank order
    point_id: str
    doc_id: str
    title: str
    source: str
    chunk_index: int
    score: float
    sensitivity: Sensitivity
    allowed_roles: tuple[Role, ...]
    text: str                                   # raw chunk text (used for allowlists; untrusted for prompts)
    lang: str

@dataclass(slots=True)
class RetrievalResult:
    chunks: list[RetrievedChunk]
    results: list[StageResult]                  # embedding, vector_search, rbac_postfilter, context_scan
    latency_ms: float
    dropped_count: int = 0
    embedding_tokens: int = 0
    top_score: float | None = None

@dataclass(slots=True, frozen=True)
class HistoryTurn:
    role: MessageRole
    content: str                                # already redacted; never blocked turns

@dataclass(slots=True)
class GenerationResult:
    answer: str
    latency_ms: float
    model: str
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str | None
    results: list[StageResult]                  # [llm_generation]

@dataclass(slots=True, frozen=True)
class SourceDocument:
    doc_id: str
    title: str
    source: str                                 # "kb/<rel_path>" | "upload/<filename>"
    filename: str
    content: bytes
    media_type: MediaType
    allowed_roles: tuple[Role, ...]             # already normalized via access_policy
    sensitivity: Sensitivity
    lang: str
    origin: Literal["seed", "upload"]
    ingested_by: str

@dataclass(slots=True, frozen=True)
class QuarantinedChunk:
    chunk_index: int
    text: str
    score: float
    matched_rules: tuple[str, ...]

@dataclass(slots=True)
class IngestionReport:
    doc_id: str
    sha256: str
    chunks_total: int
    chunks_indexed: int
    quarantined: list[QuarantinedChunk]
    char_count: int
    page_count: int | None
    duration_ms: float
    embedding_tokens: int

@dataclass(slots=True, frozen=True)
class KBEntry:
    rel_path: str                               # posix, relative to KB_DIR
    abs_path: str
    doc_id: str                                 # kb_doc_id(rel_path)
    title: str
    allowed_roles: tuple[Role, ...]
    sensitivity: Sensitivity
    lang: str
    media_type: MediaType
    metadata_source: Literal["manifest", "front_matter", "sidecar", "defaults"]

class PIIRedactor(Protocol):
    def redact(self, text: str, *, direction: Literal["input", "output"],
               allowlist: frozenset[str] = frozenset()) -> RedactionResult: ...
    def build_allowlist(self, texts: Sequence[str]) -> frozenset[str]: ...

class InputGuard(Protocol):
    async def inspect(self, text: str, *, profile: SecurityProfile, role: Role) -> GuardrailDecision: ...

class OutputGuard(Protocol):
    async def inspect(self, answer: str, *, profile: SecurityProfile, chunks: Sequence[RetrievedChunk],
                      question: str, lang: Lang) -> GuardrailDecision: ...

class RAGEngine(Protocol):
    async def retrieve(self, query: str, *, role: Role, profile: SecurityProfile) -> RetrievalResult: ...
    async def generate(self, question: str, *, chunks: Sequence[RetrievedChunk], history: Sequence[HistoryTurn],
                       profile: SecurityProfile, lang: Lang) -> GenerationResult: ...

class Ingestor(Protocol):
    async def ingest(self, doc: SourceDocument) -> IngestionReport: ...   # deletes existing points of doc_id first
    async def delete_document(self, doc_id: str) -> int: ...
    async def count_points(self, doc_id: str | None = None) -> int: ...

@dataclass(slots=True)
class AIEngines:
    pii: PIIRedactor
    input_guard: InputGuard
    output_guard: OutputGuard
    rag: RAGEngine
    ingestion: Ingestor
    async def startup(self) -> None:            # real impl: ensure collection/indexes, load spaCy
        return None
    async def health(self) -> dict[str, bool]:  # {"qdrant": bool}
        return {}
    async def aclose(self) -> None:
        return None
