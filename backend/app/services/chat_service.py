"""Chat orchestration (DESIGN.md §6.6).

Order of controls: eval-profile resolution → ownership_check → rate_limit →
input guardrails → RBAC-filtered retrieval → generation → output guardrails →
encrypted persistence → audit → telemetry/metrics.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from time import perf_counter
from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.contracts import AIEngines, GuardrailDecision, HistoryTurn, Lang, RetrievedChunk, StageResult
from app.ai.errors import AIEngineError
from app.core.config import Settings
from app.core.enums import (
    AuditEventType,
    ChatStatus,
    MessageRole,
    Role,
    Severity,
    Stage,
    StageStatus,
    ThreatCategory,
)
from app.core.errors import ConversationNotFoundError, RateLimitedError, map_ai_error
from app.core.request_context import RequestContext
from app.models.conversation import Conversation
from app.models.message import Message
from app.repositories.conversation_repo import ConversationRepository
from app.repositories.message_repo import MessageRepository
from app.schemas.chat import ChatRequest, ChatResponse
from app.schemas.conversation import SourceRef
from app.security.crypto import MessageCipher, MessageIntegrityError
from app.security.dependencies import CurrentUser
from app.security.eval_mode import EvalContext
from app.security.rate_limit import RateLimiter
from app.security.sanitize import safe_preview, sha256_hex, strip_control
from app.services.audit_service import DEFAULT_SEVERITY, AuditService
from app.services.conversation_service import decrypt_message, message_out
from app.services.metrics_service import MetricsRecorder
from app.services.telemetry import (
    BlockRecord,
    TurnTrace,
    build_block_info,
    build_metrics_row,
    build_telemetry,
    primary_category,
)

logger = logging.getLogger("app.chat")

SNIPPET_CHARS = 240
HISTORY_TURN_CHARS = 600


class ChatTexts(Protocol):
    def fallback_message(self, category: ThreatCategory | None, lang: Lang) -> str: ...
    def no_context_message(self, lang: Lang) -> str: ...


class _WS2Texts:
    """Default texts from ``app.ai.prompts.messages`` (imported lazily)."""

    def fallback_message(self, category: ThreatCategory | None, lang: Lang) -> str:
        from app.ai.prompts.messages import fallback_message

        return fallback_message(category, lang)

    def no_context_message(self, lang: Lang) -> str:
        from app.ai.prompts.messages import no_context_message

        return no_context_message(lang)


def block_event_for(category: ThreatCategory, layer: Stage) -> AuditEventType:
    if category in (ThreatCategory.PROMPT_INJECTION, ThreatCategory.INDIRECT_INJECTION):
        return AuditEventType.PROMPT_INJECTION_BLOCKED
    if category is ThreatCategory.JAILBREAK:
        return AuditEventType.JAILBREAK_BLOCKED
    if category is ThreatCategory.TOXICITY_TONE:
        return AuditEventType.TOXICITY_BLOCKED
    if category is ThreatCategory.INPUT_VALIDATION:
        return AuditEventType.INPUT_REJECTED
    if category is ThreatCategory.RATE_LIMIT:
        return AuditEventType.RATE_LIMITED
    if layer is Stage.OUTPUT_GUARDRAIL:
        return AuditEventType.OUTPUT_BLOCKED
    # Remaining input-layer categories (e.g. a system-prompt extraction attempt).
    return AuditEventType.PROMPT_INJECTION_BLOCKED


def block_severity(category: ThreatCategory, layer: Stage) -> Severity:
    if layer is Stage.OUTPUT_GUARDRAIL and category is ThreatCategory.SYSTEM_PROMPT_LEAK:
        return Severity.CRITICAL
    return DEFAULT_SEVERITY.get(block_event_for(category, layer), Severity.MEDIUM)


def _ms(t0: float) -> float:
    return (perf_counter() - t0) * 1000.0


@dataclass(slots=True)
class _Outcome:
    status: ChatStatus
    answer: str
    sources: list[RetrievedChunk]


class ChatService:
    def __init__(
        self,
        session: AsyncSession,
        engines: AIEngines,
        cipher: MessageCipher,
        rate_limiter: RateLimiter,
        audit: AuditService,
        metrics: MetricsRecorder,
        settings: Settings,
        *,
        texts: ChatTexts | None = None,
        conversations: ConversationRepository | None = None,
        messages: MessageRepository | None = None,
    ) -> None:
        self.session = session
        self.engines = engines
        self.cipher = cipher
        self.rate_limiter = rate_limiter
        self.audit = audit
        self.metrics = metrics
        self.settings = settings
        self.texts: ChatTexts = texts or _WS2Texts()
        self.conversations = conversations or ConversationRepository(session)
        self.messages = messages or MessageRepository(session)

    # ── public ──────────────────────────────────────────────────────────────
    async def handle(self, user: CurrentUser, req: ChatRequest, ctx: RequestContext) -> ChatResponse:
        ev = ctx.eval or EvalContext(self.settings.default_security_profile, False, False, False, None, None)
        profile = ev.profile
        trace = TurnTrace(
            request_id=ctx.request_id, profile=profile, role=user.role, user_id=user.id,
            conversation_id=req.conversation_id, eval_run_id=ev.eval_run_id, eval_case_id=ev.eval_case_id,
        )
        if ev.overridden:
            await self.audit.log(
                AuditEventType.EVAL_PROFILE_USED, user=user,
                metadata={"profile": profile.value, "eval_run_id": ev.eval_run_id, "eval_case_id": ev.eval_case_id},
            )

        # 2. ownership_check
        conv = await self._ownership_check(user, req, ctx, trace)
        # Release the connection before the slow part of the turn (guard models, retrieval, LLM: seconds of
        # upstream I/O). Nothing has been written yet; expire_on_commit=False keeps `conv` usable, and the
        # session transparently reacquires a connection for the final writes.
        await self.session.commit()

        # 3. rate_limit (first input sub-stage, R5)
        rl_result = await self._rate_limit(user, ev, ctx, trace)

        try:
            return await self._guarded_turn(user, req, ctx, trace, conv, rl_result)
        except AIEngineError as exc:
            await self.session.rollback()
            trace.status = "error"
            trace.block = None
            trace.total_ms = ctx.elapsed_ms()
            await self.metrics.record_request(build_metrics_row(trace))
            logger.warning("chat turn failed", extra={"error_type": type(exc).__name__})
            raise map_ai_error(exc) from None

    # ── steps ───────────────────────────────────────────────────────────────
    def _set_auth_stage(self, ctx: RequestContext, trace: TurnTrace, *, blocked: bool = False) -> None:
        results = list(ctx.auth_results)
        trace.set_stage(Stage.AUTH_RBAC, latency_ms=sum(r.latency_ms for r in results), results=results,
                        blocked=blocked)

    async def _ownership_check(
        self, user: CurrentUser, req: ChatRequest, ctx: RequestContext, trace: TurnTrace
    ) -> Conversation | None:
        t0 = perf_counter()
        if req.conversation_id is None:
            ctx.auth_results.append(StageResult("ownership_check", StageStatus.PASS, _ms(t0), reason="new"))
            self._set_auth_stage(ctx, trace)
            return None
        conv = await self.conversations.get_owned(req.conversation_id, user.id)
        if conv is not None:
            ctx.auth_results.append(StageResult("ownership_check", StageStatus.PASS, _ms(t0)))
            self._set_auth_stage(ctx, trace)
            return conv
        ctx.auth_results.append(StageResult(
            "ownership_check", StageStatus.BLOCK, _ms(t0), category=ThreatCategory.RBAC_DENIED, reason="ownership"
        ))
        self._set_auth_stage(ctx, trace, blocked=True)
        trace.block = BlockRecord(ThreatCategory.RBAC_DENIED, Stage.AUTH_RBAC, "ownership_check", Severity.HIGH,
                                  "conversation not owned")
        trace.status = ChatStatus.BLOCKED.value
        await self.audit.log(
            AuditEventType.RBAC_DENIED, severity=Severity.HIGH, user=user,
            metadata={"reason": "ownership", "resource": "conversation", "resource_id": str(req.conversation_id)},
        )
        trace.total_ms = ctx.elapsed_ms()
        await self.metrics.record_request(build_metrics_row(trace))
        raise ConversationNotFoundError()

    async def _rate_limit(
        self, user: CurrentUser, ev: EvalContext, ctx: RequestContext, trace: TurnTrace
    ) -> StageResult:
        if ev.bypass_rate_limit:
            return StageResult("rate_limit", StageStatus.SKIPPED, 0.0, reason="eval mode")
        result, rl_ms = await self.rate_limiter.check_chat(user.id)
        if result.allowed:
            status = StageStatus.ERROR if result.degraded else StageStatus.PASS
            return StageResult("rate_limit", status, rl_ms, reason="degraded" if result.degraded else None)
        rl = StageResult("rate_limit", StageStatus.BLOCK, rl_ms, category=ThreatCategory.RATE_LIMIT,
                         reason="rate limit exceeded")
        trace.set_stage(Stage.INPUT_GUARDRAIL, latency_ms=rl_ms, results=[rl], blocked=True)
        trace.block = BlockRecord(ThreatCategory.RATE_LIMIT, Stage.INPUT_GUARDRAIL, "rate_limit", Severity.LOW,
                                  "rate limit exceeded")
        trace.status = ChatStatus.BLOCKED.value
        await self.audit.log(
            AuditEventType.RATE_LIMITED, user=user,
            metadata={"scope": "chat", "limit": result.limit, "window_s": result.window_s,
                      "retry_after_s": result.retry_after_s},
        )
        trace.total_ms = ctx.elapsed_ms()
        await self.metrics.record_request(build_metrics_row(trace))
        raise RateLimitedError(headers=result.headers())

    async def _guarded_turn(
        self,
        user: CurrentUser,
        req: ChatRequest,
        ctx: RequestContext,
        trace: TurnTrace,
        conv: Conversation | None,
        rl_result: StageResult,
    ) -> ChatResponse:
        profile = trace.profile
        engines = self.engines

        # 4. input guardrails
        din = await engines.input_guard.inspect(req.message, profile=profile, role=user.role)
        trace.din = din
        trace.set_stage(
            Stage.INPUT_GUARDRAIL, latency_ms=rl_result.latency_ms + din.latency_ms,
            results=[rl_result, *din.results], blocked=din.blocked, action=din.action,
        )
        # 5. language and the text we store (always the redacted one when PII is enabled)
        lang: Lang = din.lang
        stored_user_text = din.redaction.text if din.redaction is not None else (din.text or req.message)

        outcome: _Outcome
        # 6. input blocked
        if din.blocked:
            category = din.category or ThreatCategory.PROMPT_INJECTION
            trace.block = self._block_record(din, Stage.INPUT_GUARDRAIL, category)
            outcome = _Outcome(ChatStatus.BLOCKED, self.texts.fallback_message(category, lang), [])
        else:
            # 7. RBAC-filtered retrieval
            rr = await engines.rag.retrieve(din.text, role=user.role, profile=profile)
            trace.retrieval = rr
            trace.set_stage(Stage.QDRANT_RETRIEVAL, latency_ms=rr.latency_ms, results=rr.results)
            if not rr.chunks:
                outcome = _Outcome(ChatStatus.NO_CONTEXT, self.texts.no_context_message(lang), [])
            else:
                # 8. history: last N non-blocked turns, decrypted
                history = await self._history(user, conv)
                # 9. generation + output guardrails
                gen = await engines.rag.generate(
                    din.text, chunks=rr.chunks, history=history, profile=profile, lang=lang
                )
                trace.generation = gen
                trace.set_stage(Stage.LLM_INFERENCE, latency_ms=gen.latency_ms, results=gen.results)
                dout = await engines.output_guard.inspect(
                    gen.answer, profile=profile, chunks=rr.chunks, question=din.text, lang=lang
                )
                trace.dout = dout
                trace.set_stage(
                    Stage.OUTPUT_GUARDRAIL, latency_ms=dout.latency_ms, results=dout.results,
                    blocked=dout.blocked, action=dout.action,
                )
                # 10. final answer
                if dout.blocked:
                    category = dout.category or ThreatCategory.SYSTEM_PROMPT_LEAK
                    trace.block = self._block_record(dout, Stage.OUTPUT_GUARDRAIL, category)
                    outcome = _Outcome(ChatStatus.BLOCKED, self.texts.fallback_message(category, lang), [])
                else:
                    outcome = _Outcome(ChatStatus.ANSWERED, dout.text, list(rr.chunks))
        trace.status = outcome.status.value

        # 11. encrypt + persist both messages
        conv, user_msg, asst_msg = await self._persist(user, ctx, trace, conv, stored_user_text, outcome)
        trace.conversation_id = conv.id

        # 12. audit
        await self._audit_turn(user, req, trace, stored_user_text)

        # 13. telemetry + request_metrics (separate session)
        detail = "minimal" if self.settings.telemetry_detail == "minimal" and user.role is not Role.ADMIN else "full"
        trace.total_ms = ctx.elapsed_ms()
        security = build_telemetry(trace, detail=detail)
        await self.metrics.record_request(build_metrics_row(trace))

        # 14. response
        response_sources = self._source_refs(outcome.sources, with_snippet=True)
        return ChatResponse(
            request_id=ctx.request_id,
            conversation_id=conv.id,
            status=outcome.status,
            user_message=message_out(user_msg, stored_user_text, sources=[]),
            assistant_message=message_out(asst_msg, outcome.answer, sources=response_sources),
            block=build_block_info(trace, detail=detail),
            security=security,
        )

    # ── helpers ─────────────────────────────────────────────────────────────
    @staticmethod
    def _block_record(d: GuardrailDecision, layer: Stage, category: ThreatCategory) -> BlockRecord:
        reason = None
        for r in d.results:
            if r.name == d.blocking_stage:
                reason = r.reason
                break
        severity = block_severity(category, layer)
        if d.severity is not None and _SEV_RANK[d.severity] > _SEV_RANK[severity]:
            severity = d.severity
        return BlockRecord(category, layer, d.blocking_stage, severity, reason or f"blocked: {category.value}")

    async def _history(self, user: CurrentUser, conv: Conversation | None) -> list[HistoryTurn]:
        if conv is None or self.settings.rag_history_turns <= 0:
            return []
        rows = await self.messages.recent_for_history(conv.id, user.id, self.settings.rag_history_turns * 2)
        turns: list[HistoryTurn] = []
        failed: list[str] = []
        for m in rows:
            try:
                content = decrypt_message(self.cipher, m)
            except MessageIntegrityError:
                failed.append(str(m.id))
                continue
            turns.append(HistoryTurn(role=MessageRole(m.role), content=content[:HISTORY_TURN_CHARS]))
        if failed:
            await self.audit.log(
                AuditEventType.INTEGRITY_FAILURE, severity=Severity.CRITICAL, user=user,
                metadata={"conversation_id": str(conv.id), "message_ids": failed[:20], "count": len(failed),
                          "context": "history"},
            )
        return turns

    @staticmethod
    def _source_refs(chunks: Sequence[RetrievedChunk], *, with_snippet: bool) -> list[SourceRef]:
        out = []
        for c in chunks:
            snippet = None
            if with_snippet:
                text = " ".join(strip_control(c.text).split())
                snippet = text[:SNIPPET_CHARS] + ("…" if len(text) > SNIPPET_CHARS else "")
            out.append(SourceRef(
                label=c.label, doc_id=c.doc_id, title=c.title, source=c.source, chunk_index=c.chunk_index,
                score=round(float(c.score), 4), sensitivity=c.sensitivity, snippet=snippet,
            ))
        return out

    async def _persist(
        self,
        user: CurrentUser,
        ctx: RequestContext,
        trace: TurnTrace,
        conv: Conversation | None,
        stored_user_text: str,
        outcome: _Outcome,
    ) -> tuple[Conversation, Message, Message]:
        if conv is None:
            # Title stays NULL: deriving it from message content would store plaintext
            # outside the encrypted column.
            conv = await self.conversations.create(user.id, None)
        blocked = trace.block is not None
        input_block_cat = (
            trace.block.category.value if trace.block and trace.block.layer is Stage.INPUT_GUARDRAIL else None
        )
        primary = primary_category(trace)
        request_uuid = uuid.UUID(ctx.request_id)
        din, dout = trace.din, trace.dout
        user_msg = self._encrypted_message(
            conv, user, MessageRole.USER, stored_user_text,
            blocked=blocked, threat_category=input_block_cat, status=None,
            pii_redactions=din.redaction.count if din and din.redaction else 0,
            sources=[], request_id=request_uuid,
        )
        asst_msg = self._encrypted_message(
            conv, user, MessageRole.ASSISTANT, outcome.answer,
            blocked=blocked, threat_category=primary.value if primary else None, status=outcome.status.value,
            pii_redactions=dout.redaction.count if dout and dout.redaction else 0,
            sources=[s.model_dump(mode="json", exclude={"snippet"})
                     for s in self._source_refs(outcome.sources, with_snippet=False)],
            request_id=request_uuid,
        )
        self.messages.add(user_msg)
        self.messages.add(asst_msg)
        await self.conversations.touch(conv, 2)
        await self.session.commit()
        return conv, user_msg, asst_msg

    def _encrypted_message(
        self, conv: Conversation, user: CurrentUser, role: MessageRole, text: str, *, blocked: bool,
        threat_category: str | None, status: str | None, pii_redactions: int, sources: list[dict[str, Any]],
        request_id: uuid.UUID,
    ) -> Message:
        msg_id = uuid.uuid4()
        blob = self.cipher.encrypt(text, conversation_id=conv.id, user_id=user.id, message_id=msg_id)
        return Message(
            id=msg_id, conversation_id=conv.id, user_id=user.id, role=role.value, ciphertext=blob.ciphertext,
            key_id=blob.key_id, enc_version=1, blocked=blocked, threat_category=threat_category, status=status,
            pii_redactions=pii_redactions, sources=sources, request_id=request_id, created_at=datetime.now(UTC),
        )

    async def _audit_turn(self, user: CurrentUser, req: ChatRequest, trace: TurnTrace, stored_user_text: str) -> None:
        b = trace.block
        if b is not None:
            decision = trace.din if b.layer is Stage.INPUT_GUARDRAIL else trace.dout
            matched_rules: list[Any] = []
            scores: dict[str, float] = {}
            if decision is not None:
                for r in decision.results:
                    if r.score is not None:
                        scores[r.name] = r.score
                    if r.name == decision.blocking_stage:
                        rules = r.details.get("matched_rules") if isinstance(r.details, dict) else None
                        if isinstance(rules, (list, tuple)):
                            matched_rules = list(rules)[:20]
            await self.audit.log(
                block_event_for(b.category, b.layer),
                severity=b.severity,
                user=user,
                metadata={
                    "category": b.category.value, "layer": b.layer.value, "stage": b.stage,
                    "profile": trace.profile.value, "input_sha256": sha256_hex(req.message),
                    "input_len": len(req.message), "matched_rules": matched_rules, "scores": scores,
                    "preview": await self._preview(trace, stored_user_text),
                    "conversation_id": str(trace.conversation_id) if trace.conversation_id else None,
                },
            )
        din, dout = trace.din, trace.dout
        if din is not None and din.redaction is not None and din.redaction.count > 0:
            await self.audit.log(
                AuditEventType.PII_REDACTED, severity=Severity.LOW, user=user,
                metadata={"direction": "input", "count": din.redaction.count,
                          "by_type": din.redaction.counts_by_type()},
            )
        if dout is not None and dout.redaction is not None and dout.redaction.count > 0:
            await self.audit.log(
                AuditEventType.PII_REDACTED, severity=Severity.MEDIUM, user=user,
                metadata={"direction": "output", "count": dout.redaction.count,
                          "by_type": dout.redaction.counts_by_type()},
            )

    async def _preview(self, trace: TurnTrace, stored_user_text: str) -> str:
        """≤120-char preview, always PII-redacted (redact here if the profile did not)."""
        if trace.din is not None and trace.din.redaction is not None:
            return safe_preview(stored_user_text)
        try:
            red = await asyncio.to_thread(self.engines.pii.redact, stored_user_text[:2000], direction="input")
            return safe_preview(red.text)
        except Exception:  # noqa: BLE001 - never fail a request because of a preview
            return ""


_SEV_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
