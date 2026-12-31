"""Builders for the OpenAI clients used by WS2. Construction performs no network calls."""
from __future__ import annotations

from typing import Any

from langchain_openai import ChatOpenAI, OpenAIEmbeddings
from openai import AsyncOpenAI


def build_async_openai(settings: Any) -> AsyncOpenAI:
    return AsyncOpenAI(
        api_key=settings.openai_api_key.get_secret_value(),
        timeout=float(settings.openai_timeout_s),
        max_retries=int(settings.openai_max_retries),
    )


def build_chat_model(settings: Any) -> ChatOpenAI:
    return ChatOpenAI(
        model=settings.openai_chat_model,
        api_key=settings.openai_api_key,
        temperature=float(settings.llm_temperature),
        max_tokens=int(settings.llm_max_tokens),
        timeout=float(settings.openai_timeout_s),
        max_retries=int(settings.openai_max_retries),
    )


def build_guard_model(settings: Any) -> ChatOpenAI:
    """Deterministic, short-output model for the classifier / tone judge (bounded by GUARD_TIMEOUT_S)."""
    return ChatOpenAI(
        model=settings.openai_guard_model,
        api_key=settings.openai_api_key,
        temperature=0.0,
        max_tokens=300,
        timeout=float(settings.guard_timeout_s),
        max_retries=1,
    )


def build_embeddings(settings: Any) -> OpenAIEmbeddings:
    kwargs: dict[str, Any] = {}
    if settings.openai_embedding_model.startswith("text-embedding-3"):
        kwargs["dimensions"] = int(settings.openai_embedding_dim)
    return OpenAIEmbeddings(
        model=settings.openai_embedding_model,
        api_key=settings.openai_api_key,
        timeout=float(settings.openai_timeout_s),
        max_retries=int(settings.openai_max_retries),
        check_embedding_ctx_length=False,   # risk 7: chunks are small; avoids tiktoken downloads
        **kwargs,
    )
