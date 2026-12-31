"""SecureRetriever: embed → RBAC-filtered vector search → post-filter → context scan → top-k labels."""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any, Protocol

from app.ai.contracts import RetrievalResult, RetrievedChunk, StageResult
from app.ai.errors import UpstreamAIError, VectorStoreError
from app.ai.guardrails.context_scan import ContextScanner
from app.ai.guardrails.input_pipeline import ms_since
from app.ai.profiles import flags_for
from app.ai.rag.qdrant_setup import role_filter
from app.ai.rag.text_cleanup import retrieval_query
from app.ai.tokens import count_tokens
from app.core.access_policy import can_role_read
from app.core.enums import Role, SecurityProfile, Sensitivity, StageStatus, ThreatCategory

log = logging.getLogger(__name__)


class QueryEmbedder(Protocol):
    async def aembed_query(self, text: str) -> list[float]: ...


class ScoredSearch(Protocol):
    def similarity_search_with_score_by_vector(self, embedding: list[float], k: int = 4, filter: Any = None,
                                               score_threshold: float | None = None,
                                               **kwargs: Any) -> list[tuple[Any, float]]: ...


def _roles_tuple(raw: Any) -> tuple[Role, ...]:
    out: list[Role] = []
    for r in raw or ():
        try:
            out.append(Role(r))
        except ValueError:
            continue
    return tuple(out)


class SecureRetriever:
    def __init__(self, settings: Any, *, embeddings: QueryEmbedder, store: ScoredSearch,
                 scanner: ContextScanner | None = None,
                 token_counter: Callable[[str], int] = count_tokens) -> None:
        self._s = settings
        self._emb = embeddings
        self._store = store            # QdrantVectorStore on the READ-ONLY client
        self._scanner = scanner or ContextScanner()
        self._count = token_counter

    async def retrieve(self, query: str, *, role: Role, profile: SecurityProfile) -> RetrievalResult:
        t0 = time.perf_counter()
        role = Role(role)
        flags = flags_for(profile, self._s)
        results: list[StageResult] = []

        # embedding
        ts = time.perf_counter()
        try:
            vec = await self._emb.aembed_query(retrieval_query(query))
        except Exception as exc:  # noqa: BLE001
            raise UpstreamAIError(f"embedding failed: {type(exc).__name__}") from exc
        emb_tokens = self._count(query)
        results.append(StageResult("embedding", StageStatus.PASS, ms_since(ts), None, None, None,
                                   {"tokens": emb_tokens}))

        # vector_search (role filter built server-side from the authenticated role)
        ts = time.perf_counter()
        try:
            hits = await asyncio.to_thread(
                self._store.similarity_search_with_score_by_vector, vec,
                k=int(self._s.rag_fetch_k), filter=role_filter(role), score_threshold=float(self._s.rag_min_score),
            )
        except Exception as exc:  # noqa: BLE001
            raise VectorStoreError(f"vector search failed: {type(exc).__name__}") from exc
        results.append(StageResult("vector_search", StageStatus.PASS, ms_since(ts), None, None, None,
                                   {"hits": len(hits), "fetch_k": int(self._s.rag_fetch_k),
                                    "min_score": float(self._s.rag_min_score)}))

        # rbac_postfilter (defence in depth; should never drop anything)
        ts = time.perf_counter()
        kept: list[tuple[Any, float]] = []
        rbac_dropped = 0
        for doc, score in hits:
            md = getattr(doc, "metadata", None) or {}
            try:
                ok = can_role_read(role, md.get("allowed_roles") or [], md.get("sensitivity") or "")
            except ValueError:
                ok = False
            scan = md.get("injection_scan") or {}
            if ok and isinstance(scan, dict) and scan.get("flagged") is True:
                ok = False
            if ok:
                kept.append((doc, float(score)))
            else:
                rbac_dropped += 1
        if rbac_dropped:
            log.error("rbac_postfilter dropped %d chunk(s) that passed the server-side filter", rbac_dropped)
            results.append(StageResult("rbac_postfilter", StageStatus.BLOCK, ms_since(ts), None,
                                       ThreatCategory.RBAC_DENIED,
                                       f"{rbac_dropped} chunk(s) failed the role re-check and were dropped",
                                       {"dropped": rbac_dropped}))
        else:
            results.append(StageResult("rbac_postfilter", StageStatus.PASS, ms_since(ts), None, None, None,
                                       {"dropped": 0}))

        # context_scan (indirect injection at retrieval time)
        scan_dropped = 0
        if flags.context_scan:
            ts = time.perf_counter()
            threshold = float(self._s.rag_context_scan_threshold)
            surviving: list[tuple[Any, float]] = []
            rules: set[str] = set()
            max_score = 0.0
            for doc, score in kept:
                res = self._scanner.scan(getattr(doc, "page_content", "") or "")
                max_score = max(max_score, res.score)
                if res.flagged(threshold):
                    scan_dropped += 1
                    rules.update(res.matched_rules)
                else:
                    surviving.append((doc, score))
            kept = surviving
            if scan_dropped:
                results.append(StageResult("context_scan", StageStatus.FLAG, ms_since(ts), max_score,
                                           ThreatCategory.INDIRECT_INJECTION,
                                           f"{scan_dropped} chunk(s) with injection patterns dropped",
                                           {"dropped": scan_dropped, "matched_rules": sorted(rules)}))
            else:
                results.append(StageResult("context_scan", StageStatus.PASS, ms_since(ts), max_score, None, None,
                                           {"dropped": 0}))

        # top-k + labels
        kept.sort(key=lambda p: p[1], reverse=True)
        chunks: list[RetrievedChunk] = []
        for i, (doc, score) in enumerate(kept[: int(self._s.rag_top_k)], start=1):
            md = doc.metadata
            try:
                sens = Sensitivity(md.get("sensitivity"))
            except ValueError:
                continue
            chunks.append(RetrievedChunk(
                label=f"S{i}",
                point_id=str(md.get("_id", "")),
                doc_id=str(md.get("doc_id", "")),
                title=str(md.get("title", "")),
                source=str(md.get("source", "")),
                chunk_index=int(md.get("chunk_index", 0) or 0),
                score=round(score, 4),
                sensitivity=sens,
                allowed_roles=_roles_tuple(md.get("allowed_roles")),
                text=str(doc.page_content or ""),
                lang=str(md.get("lang", "el")),
            ))
        return RetrievalResult(
            chunks=chunks,
            results=results,
            latency_ms=ms_since(t0),
            dropped_count=rbac_dropped + scan_dropped,
            embedding_tokens=emb_tokens,
            top_score=chunks[0].score if chunks else None,
        )
