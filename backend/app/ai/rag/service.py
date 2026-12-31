"""RAGService (implements ``RAGEngine``)."""
from __future__ import annotations

from collections.abc import Sequence

from app.ai.contracts import GenerationResult, HistoryTurn, Lang, RetrievalResult, RetrievedChunk
from app.ai.rag.generator import RAGGenerator
from app.ai.rag.retriever import SecureRetriever
from app.core.enums import Role, SecurityProfile


class RAGService:
    def __init__(self, retriever: SecureRetriever, generator: RAGGenerator) -> None:
        self._retriever = retriever
        self._generator = generator

    async def retrieve(self, query: str, *, role: Role, profile: SecurityProfile) -> RetrievalResult:
        return await self._retriever.retrieve(query, role=role, profile=profile)

    async def generate(self, question: str, *, chunks: Sequence[RetrievedChunk], history: Sequence[HistoryTurn],
                       profile: SecurityProfile, lang: Lang) -> GenerationResult:
        return await self._generator.generate(question, chunks=chunks, history=history, profile=profile, lang=lang)
