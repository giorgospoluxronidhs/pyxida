"""DefaultAIEngines + build_ai_engines(settings): wires every WS2 engine. Construction is offline."""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from app.ai.contracts import AIEngines
from app.ai.errors import VectorStoreError
from app.ai.guardrails.context_scan import ContextScanner
from app.ai.guardrails.heuristics import HeuristicDetector
from app.ai.guardrails.input_pipeline import InputGuardrailPipeline
from app.ai.guardrails.leakage import CanaryDetector, LeakageDetector
from app.ai.guardrails.llm_classifier import LLMInputClassifier
from app.ai.guardrails.moderation import OpenAIModerationClient
from app.ai.guardrails.output_pipeline import OutputGuardrailPipeline
from app.ai.guardrails.tone_judge import LLMToneJudge
from app.ai.ingestion.service import IngestionService
from app.ai.openai_clients import build_async_openai, build_chat_model, build_embeddings, build_guard_model
from app.ai.pii.engine import PIIEngine
from app.ai.pii.ner import NERBackend, SpacyNER
from app.ai.rag.generator import RAGGenerator
from app.ai.rag.qdrant_setup import build_qdrant_client, build_vector_store, ensure_collection
from app.ai.rag.retriever import SecureRetriever
from app.ai.rag.service import RAGService

if TYPE_CHECKING:
    from app.core.config import Settings

log = logging.getLogger(__name__)

STARTUP_ATTEMPTS = 5
STARTUP_BACKOFF_S = 2.0
HEALTH_TIMEOUT_S = 3.0


@dataclass(slots=True)
class DefaultAIEngines(AIEngines):
    settings: Any = None
    ner: NERBackend | None = None
    qdrant_rw: Any = None
    qdrant_ro: Any = None
    openai_client: Any = None
    extras: dict[str, Any] = field(default_factory=dict)

    async def startup(self) -> None:
        s = self.settings
        if isinstance(self.ner, SpacyNER) and getattr(s, "pii_ner_enabled", True):
            ok = await asyncio.to_thread(self.ner.load)
            if not ok:
                log.warning("spaCy NER unavailable; PII redaction runs regex/checksum only")
        last: Exception | None = None
        for attempt in range(1, STARTUP_ATTEMPTS + 1):
            try:
                created = await asyncio.to_thread(ensure_collection, self.qdrant_rw, s.qdrant_collection,
                                                  int(s.openai_embedding_dim))
                log.info("Qdrant collection %s ready (created=%s)", s.qdrant_collection, created)
                return
            except VectorStoreError as exc:
                last = exc
                log.warning("Qdrant not ready (attempt %d/%d): %s", attempt, STARTUP_ATTEMPTS, exc)
                if attempt < STARTUP_ATTEMPTS:
                    await asyncio.sleep(STARTUP_BACKOFF_S * attempt)
        raise VectorStoreError("Qdrant collection bootstrap failed") from last

    async def health(self) -> dict[str, bool]:
        s = self.settings
        try:
            ok = await asyncio.wait_for(asyncio.to_thread(self.qdrant_ro.collection_exists, s.qdrant_collection),
                                        timeout=HEALTH_TIMEOUT_S)
        except Exception:  # noqa: BLE001
            ok = False
        return {"qdrant": bool(ok)}

    async def aclose(self) -> None:
        for client in (self.qdrant_ro, self.qdrant_rw):
            try:
                if client is not None:
                    client.close()
            except Exception as exc:  # noqa: BLE001
                log.debug("qdrant client close failed: %s", type(exc).__name__)
        if self.openai_client is not None:
            try:
                await self.openai_client.close()
            except Exception as exc:  # noqa: BLE001
                log.debug("openai client close failed: %s", type(exc).__name__)


def build_ai_engines(settings: Settings) -> AIEngines:
    ner = SpacyNER() if settings.pii_ner_enabled else None
    pii = PIIEngine.from_settings(settings, ner=ner)

    openai_client = build_async_openai(settings)
    chat = build_chat_model(settings)
    guard = build_guard_model(settings)
    embeddings = build_embeddings(settings)
    moderation = OpenAIModerationClient(openai_client, settings.openai_moderation_model)
    classifier = LLMInputClassifier(guard)
    tone_judge = LLMToneJudge(guard)

    heuristics = HeuristicDetector()
    scanner = ContextScanner(heuristics)
    input_guard = InputGuardrailPipeline(settings, pii=pii, heuristics=heuristics, moderation=moderation,
                                         classifier=classifier)
    output_guard = OutputGuardrailPipeline(
        settings, pii=pii, canary=CanaryDetector(settings.canary_token.get_secret_value()),
        leakage=LeakageDetector(ngram=settings.guard_leakage_ngram, min_shared=settings.guard_leakage_min_shared),
        moderation=moderation, tone_judge=tone_judge,
    )

    qdrant_rw = build_qdrant_client(settings, read_only=False)
    qdrant_ro = build_qdrant_client(settings, read_only=True)
    store_rw = build_vector_store(qdrant_rw, settings.qdrant_collection, embeddings)
    store_ro = build_vector_store(qdrant_ro, settings.qdrant_collection, embeddings)

    rag = RAGService(SecureRetriever(settings, embeddings=embeddings, store=store_ro, scanner=scanner),
                     RAGGenerator(settings, chat_model=chat))
    ingestion = IngestionService(settings, store=store_rw, client=qdrant_rw, collection=settings.qdrant_collection,
                                 scanner=scanner, classifier=classifier)
    return DefaultAIEngines(
        pii=pii, input_guard=input_guard, output_guard=output_guard, rag=rag, ingestion=ingestion,
        settings=settings, ner=ner, qdrant_rw=qdrant_rw, qdrant_ro=qdrant_ro, openai_client=openai_client,
    )
