"""IngestionService (implements ``Ingestor``): extract → split → scan/quarantine → embed + upsert.

Pure engine: no database, Redis or audit access. Quarantined chunks are returned in the report
(WS1 persists them in Postgres) and are NEVER embedded or upserted (R7).
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import logging
import time
import uuid
from collections.abc import Callable
from typing import Any, Protocol

from langchain_core.documents import Document

from app.ai.contracts import POINT_NAMESPACE, IngestionReport, QuarantinedChunk, SourceDocument
from app.ai.errors import AIEngineError, DocumentParseError, UpstreamAIError, VectorStoreError
from app.ai.guardrails.context_scan import ContextScanner
from app.ai.guardrails.input_pipeline import ms_since
from app.ai.guardrails.llm_classifier import InputClassifier
from app.ai.ingestion.loaders import extract_text, strip_front_matter
from app.ai.ingestion.splitter import make_splitter
from app.ai.rag.qdrant_setup import doc_filter
from app.ai.text_normalize import normalize_text
from app.ai.tokens import count_tokens

log = logging.getLogger(__name__)

EXTRACT_TIMEOUT_S = 30.0
LLM_SCAN_RULE = "LLM-CLASSIFIER"


class DocumentStore(Protocol):
    def add_documents(self, documents: list[Document], ids: list[str] | None = None, **kwargs: Any) -> list[str]: ...


def point_id(doc_id: str, chunk_index: int) -> str:
    return str(uuid.uuid5(POINT_NAMESPACE, f"{doc_id}:{chunk_index}"))


def _is_openai_error(exc: BaseException) -> bool:
    try:
        import openai  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return False
    return isinstance(exc, openai.OpenAIError)


class IngestionService:
    def __init__(self, settings: Any, *, store: DocumentStore, client: Any, collection: str,
                 scanner: ContextScanner | None = None, classifier: InputClassifier | None = None,
                 token_counter: Callable[[str], int] = count_tokens) -> None:
        self._s = settings
        self._store = store            # QdrantVectorStore on the READ-WRITE client
        self._client = client          # QdrantClient (read-write) for delete/count
        self._collection = collection
        self._scanner = scanner or ContextScanner()
        self._classifier = classifier
        self._count = token_counter
        self._splitter = make_splitter(int(settings.rag_chunk_size), int(settings.rag_chunk_overlap))

    async def _llm_scan(self, text: str) -> float | None:
        if self._classifier is None or not getattr(self._s, "ingest_llm_scan_enabled", False):
            return None
        try:
            verdict = await asyncio.wait_for(self._classifier.classify(text), timeout=float(self._s.guard_timeout_s))
        except Exception as exc:  # noqa: BLE001 — the optional LLM scan never blocks ingestion on errors
            log.warning("ingestion LLM scan failed: %s", type(exc).__name__)
            return None
        return max(verdict.prompt_injection, verdict.jailbreak)

    async def ingest(self, doc: SourceDocument) -> IngestionReport:
        t0 = time.perf_counter()
        sha = hashlib.sha256(doc.content).hexdigest()
        try:
            text, page_count = await asyncio.wait_for(
                asyncio.to_thread(extract_text, doc.content, doc.media_type,
                                  max_pages=int(self._s.max_pdf_pages), max_chars=int(self._s.max_document_chars)),
                timeout=EXTRACT_TIMEOUT_S,
            )
        except TimeoutError as exc:
            raise DocumentParseError("text extraction timed out") from exc
        if doc.media_type in ("text/markdown", "text/plain"):
            text = strip_front_matter(text)
        raw_chunks = [c for c in self._splitter.split_text(text) if c.strip()]
        if not raw_chunks:
            raise DocumentParseError("document contains no text after front-matter removal")

        threshold = float(self._s.ingest_injection_threshold)
        clf_threshold = float(getattr(self._s, "guard_llm_classifier_threshold", 0.7))
        now = dt.datetime.now(dt.UTC).isoformat(timespec="microseconds")
        quarantined: list[QuarantinedChunk] = []
        documents: list[Document] = []
        ids: list[str] = []
        embedding_tokens = 0
        for idx, raw in enumerate(raw_chunks):
            scan = self._scanner.scan(raw)
            score, rules = scan.score, list(scan.matched_rules)
            if score < threshold:
                llm_score = await self._llm_scan(raw)
                if llm_score is not None and llm_score >= clf_threshold:
                    score, rules = max(score, llm_score), [*rules, LLM_SCAN_RULE]
            if score >= threshold or LLM_SCAN_RULE in rules:
                quarantined.append(QuarantinedChunk(chunk_index=idx, text=raw, score=round(score, 4),
                                                    matched_rules=tuple(rules)))
                continue
            clean = normalize_text(raw).sanitized      # Trojan-Source defence for stored text
            metadata = {
                "doc_id": doc.doc_id,
                "title": doc.title,
                "source": doc.source,
                "allowed_roles": [r.value for r in doc.allowed_roles],
                "sensitivity": doc.sensitivity.value,
                "chunk_index": idx,
                "chunk_sha256": hashlib.sha256(clean.encode("utf-8")).hexdigest(),
                "sha256": sha,
                "ingested_by": doc.ingested_by,
                "ingested_at": now,
                "lang": doc.lang,
                "origin": doc.origin,
                "injection_scan": {"score": round(score, 4), "flagged": False, "rules": rules},
            }
            documents.append(Document(page_content=clean, metadata=metadata))
            ids.append(point_id(doc.doc_id, idx))
            embedding_tokens += self._count(clean)

        await self._delete_points(doc.doc_id)
        if documents:
            try:
                await asyncio.to_thread(self._store.add_documents, documents, ids=ids)
            except AIEngineError:
                raise
            except Exception as exc:  # noqa: BLE001
                if _is_openai_error(exc):
                    raise UpstreamAIError(f"embedding failed: {type(exc).__name__}") from exc
                raise VectorStoreError(f"upsert failed: {type(exc).__name__}") from exc
        if quarantined:
            log.info("document %s: %d/%d chunk(s) quarantined", doc.doc_id, len(quarantined), len(raw_chunks))
        return IngestionReport(
            doc_id=doc.doc_id, sha256=sha, chunks_total=len(raw_chunks), chunks_indexed=len(documents),
            quarantined=quarantined, char_count=len(text), page_count=page_count,
            duration_ms=ms_since(t0), embedding_tokens=embedding_tokens,
        )

    async def _delete_points(self, doc_id: str) -> None:
        from qdrant_client import models  # noqa: PLC0415

        try:
            await asyncio.to_thread(self._client.delete, collection_name=self._collection,
                                    points_selector=models.FilterSelector(filter=doc_filter(doc_id)), wait=True)
        except Exception as exc:  # noqa: BLE001
            raise VectorStoreError(f"delete failed: {type(exc).__name__}") from exc

    async def delete_document(self, doc_id: str) -> int:
        n = await self.count_points(doc_id)
        await self._delete_points(doc_id)
        return n

    async def count_points(self, doc_id: str | None = None) -> int:
        try:
            res = await asyncio.to_thread(self._client.count, collection_name=self._collection,
                                          count_filter=doc_filter(doc_id) if doc_id else None, exact=True)
        except Exception as exc:  # noqa: BLE001
            raise VectorStoreError(f"count failed: {type(exc).__name__}") from exc
        return int(res.count)
