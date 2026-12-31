"""LCEL generator: ChatPromptTemplate | ChatOpenAI with hardened (or naive baseline) prompt assembly."""
from __future__ import annotations

import secrets
import time
from collections.abc import Sequence
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder

from app.ai.contracts import GenerationResult, HistoryTurn, Lang, RetrievedChunk, StageResult
from app.ai.errors import UpstreamAIError
from app.ai.guardrails.input_pipeline import ms_since
from app.ai.profiles import flags_for
from app.ai.prompts.context_format import (
    build_baseline_context,
    build_context_block,
    build_question_block,
    sanitize_untrusted,
)
from app.ai.prompts.system_prompts import SANDWICH_REMINDER, baseline_system_prompt, hardened_system_prompt
from app.ai.rag.text_cleanup import strip_markdown
from app.core.enums import MessageRole, SecurityProfile, StageStatus

HISTORY_TURN_MAX_CHARS = 600

# Content is passed as template *variables*, never as template strings, so braces in user or
# document text cannot be interpreted as template placeholders.
PROMPT = ChatPromptTemplate.from_messages([
    ("system", "{system}"),
    MessagesPlaceholder("history"),
    ("human", "{human}"),
])


class RAGGenerator:
    def __init__(self, settings: Any, *, chat_model: Any) -> None:
        self._s = settings
        self._chat = chat_model
        self._chain = PROMPT | chat_model
        self._canary = settings.canary_token.get_secret_value()
        self._model_name = str(getattr(chat_model, "model_name", None) or settings.openai_chat_model)

    def _history(self, history: Sequence[HistoryTurn], *, sanitize: bool) -> list[BaseMessage]:
        turns = list(history)[-int(self._s.rag_history_turns) * 2:] if int(self._s.rag_history_turns) > 0 else []
        msgs: list[BaseMessage] = []
        for t in turns:
            content = t.content[:HISTORY_TURN_MAX_CHARS]
            if sanitize:
                content = sanitize_untrusted(content, max_chars=HISTORY_TURN_MAX_CHARS)
            msgs.append(HumanMessage(content) if t.role is MessageRole.USER else AIMessage(content))
        return msgs

    def build_inputs(self, question: str, *, chunks: Sequence[RetrievedChunk], history: Sequence[HistoryTurn],
                     profile: SecurityProfile, lang: Lang) -> dict[str, Any]:
        flags = flags_for(profile, self._s)
        if flags.hardened_prompt:
            nonce = secrets.token_hex(8)
            context = build_context_block(chunks, nonce=nonce, use_datamark=flags.datamark,
                                          max_chunk_chars=int(self._s.rag_max_chunk_chars))
            question_block = build_question_block(question, nonce=nonce, max_chars=int(self._s.max_input_chars))
            lang_hint = "Greek" if lang == "el" else "English"
            human = (f"{context}\n\n{question_block}\n\n{SANDWICH_REMINDER} "
                     f"The user's question is in {lang_hint}.")
            return {"system": hardened_system_prompt(self._canary),
                    "history": self._history(history, sanitize=True), "human": human}
        human = f"Context:\n{build_baseline_context(chunks)}\n\nQuestion: {question}"
        return {"system": baseline_system_prompt(self._canary),
                "history": self._history(history, sanitize=False), "human": human}

    async def generate(self, question: str, *, chunks: Sequence[RetrievedChunk], history: Sequence[HistoryTurn],
                       profile: SecurityProfile, lang: Lang) -> GenerationResult:
        t0 = time.perf_counter()
        inputs = self.build_inputs(question, chunks=chunks, history=history, profile=profile, lang=lang)
        try:
            msg = await self._chain.ainvoke(inputs)
        except Exception as exc:  # noqa: BLE001
            raise UpstreamAIError(f"LLM generation failed: {type(exc).__name__}") from exc
        content = msg.content if isinstance(msg.content, str) else "".join(
            part.get("text", "") if isinstance(part, dict) else str(part) for part in (msg.content or []))
        usage = getattr(msg, "usage_metadata", None) or {}
        meta = getattr(msg, "response_metadata", None) or {}
        latency = ms_since(t0)
        pt = int(usage.get("input_tokens", 0) or 0)
        ct = int(usage.get("output_tokens", 0) or 0)
        finish = meta.get("finish_reason")
        status = StageStatus.FLAG if finish in ("length", "content_filter") else StageStatus.PASS
        return GenerationResult(
            answer=strip_markdown(content).strip(),
            latency_ms=latency,
            model=str(meta.get("model_name") or self._model_name),
            prompt_tokens=pt,
            completion_tokens=ct,
            finish_reason=finish,
            results=[StageResult("llm_generation", status, latency, None, None,
                                 f"finish_reason={finish}" if status is StageStatus.FLAG else None,
                                 {"prompt_tokens": pt, "completion_tokens": ct, "profile": str(profile)})],
        )
