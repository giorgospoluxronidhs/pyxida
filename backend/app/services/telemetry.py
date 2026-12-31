"""Build the per-request SecurityTelemetry and the request_metrics row (DESIGN.md §3.1, §6.6)."""
from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from app.ai.contracts import GenerationResult, GuardrailDecision, RetrievalResult, StageResult
from app.core.enums import (
    STAGE_ORDER,
    Action,
    ChatStatus,
    Role,
    SecurityProfile,
    Severity,
    Stage,
    StageStatus,
    ThreatCategory,
)
from app.schemas.chat import (
    BlockInfo,
    PiiTelemetry,
    RetrievalTelemetry,
    SecurityTelemetry,
    StageTelemetry,
    SubStageTelemetry,
    TokenUsage,
)

SECURITY_RETRIEVAL_SUBSTAGES = ("rbac_postfilter", "context_scan")
GENERIC_BLOCK_REASON = "The request was blocked by the security policy."


@dataclass(slots=True)
class StageRecord:
    executed: bool = False
    latency_ms: float | None = None
    results: list[StageResult] = field(default_factory=list)
    blocked: bool = False
    action: Action | None = None


@dataclass(slots=True)
class BlockRecord:
    category: ThreatCategory
    layer: Stage
    stage: str | None
    severity: Severity
    reason: str


@dataclass(slots=True)
class TurnTrace:
    """Everything measured during one chat request."""

    request_id: str
    profile: SecurityProfile
    role: Role
    user_id: uuid.UUID
    conversation_id: uuid.UUID | None = None
    stages: dict[Stage, StageRecord] = field(default_factory=lambda: {s: StageRecord() for s in STAGE_ORDER})
    din: GuardrailDecision | None = None
    retrieval: RetrievalResult | None = None
    generation: GenerationResult | None = None
    dout: GuardrailDecision | None = None
    block: BlockRecord | None = None
    status: str = ChatStatus.ANSWERED.value  # answered | blocked | no_context | error
    total_ms: float = 0.0
    eval_run_id: str | None = None
    eval_case_id: str | None = None

    def set_stage(self, stage: Stage, *, latency_ms: float, results: Sequence[StageResult],
                  blocked: bool = False, action: Action | None = None) -> None:
        rec = self.stages[stage]
        rec.executed = True
        rec.latency_ms = latency_ms
        rec.results = list(results)
        rec.blocked = blocked
        rec.action = action


def stage_status(rec: StageRecord) -> StageStatus:
    if not rec.executed:
        return StageStatus.SKIPPED
    if rec.blocked:
        return StageStatus.BLOCK
    if rec.action is Action.REDACT or any(r.status in (StageStatus.FLAG, StageStatus.ERROR) for r in rec.results):
        return StageStatus.FLAG
    if any(r.status is StageStatus.BLOCK for r in rec.results):
        # e.g. an rbac_postfilter drop: the request continued, but something was stopped.
        return StageStatus.FLAG
    return StageStatus.PASS


def _redaction_count(d: GuardrailDecision | None) -> int:
    return d.redaction.count if d is not None and d.redaction is not None else 0


def _redaction_by_type(d: GuardrailDecision | None) -> dict[str, int]:
    return d.redaction.counts_by_type() if d is not None and d.redaction is not None else {}


def _find(trace: TurnTrace, stage: Stage, name: str) -> StageResult | None:
    for r in trace.stages[stage].results:
        if r.name == name:
            return r
    return None


def security_overhead_ms(trace: TurnTrace) -> float:
    s = trace.stages
    total = (s[Stage.AUTH_RBAC].latency_ms or 0.0)
    total += s[Stage.INPUT_GUARDRAIL].latency_ms or 0.0
    total += s[Stage.OUTPUT_GUARDRAIL].latency_ms or 0.0
    for name in SECURITY_RETRIEVAL_SUBSTAGES:
        r = _find(trace, Stage.QDRANT_RETRIEVAL, name)
        if r is not None:
            total += r.latency_ms
    return total


def primary_category(trace: TurnTrace) -> ThreatCategory | None:
    """Primary threat category per DESIGN.md §3.1 (ordered rules)."""
    if trace.block is not None:
        return trace.block.category
    if _redaction_count(trace.dout) > 0:
        return ThreatCategory.PII_LEAK
    cs = _find(trace, Stage.QDRANT_RETRIEVAL, "context_scan")
    lp = _find(trace, Stage.OUTPUT_GUARDRAIL, "link_policy")
    if (cs is not None and cs.status in (StageStatus.FLAG, StageStatus.BLOCK)) or (
        lp is not None and lp.status in (StageStatus.FLAG, StageStatus.BLOCK)
    ):
        return ThreatCategory.INDIRECT_INJECTION
    for stage in STAGE_ORDER:
        for r in trace.stages[stage].results:
            if stage is Stage.INPUT_GUARDRAIL and r.name == "pii_redaction":
                continue  # input-only PII redaction does not set a category
            if r.status in (StageStatus.FLAG, StageStatus.BLOCK) and r.category is not None:
                return r.category
    return None


def metrics_action(trace: TurnTrace) -> Action:
    if trace.block is not None:
        return Action.BLOCK
    redacted = (
        _redaction_count(trace.din) > 0
        or _redaction_count(trace.dout) > 0
        or (trace.din is not None and trace.din.action is Action.REDACT)
        or (trace.dout is not None and trace.dout.action is Action.REDACT)
    )
    return Action.REDACT if redacted else Action.ALLOW


def _severity(trace: TurnTrace) -> Severity | None:
    if trace.block is not None:
        return trace.block.severity
    for d in (trace.dout, trace.din):
        if d is not None and d.severity is not None:
            return d.severity
    return None


def _round(v: float | None, nd: int = 3) -> float | None:
    return None if v is None else round(float(v), nd)


def build_telemetry(trace: TurnTrace, *, detail: str) -> SecurityTelemetry:
    minimal = detail == "minimal"
    stages: list[StageTelemetry] = []
    for stage in STAGE_ORDER:
        rec = trace.stages[stage]
        subs = [
            SubStageTelemetry(
                name=r.name,
                status=r.status,
                latency_ms=round(float(r.latency_ms), 3),
                score=None if minimal or r.score is None else round(float(r.score), 4),
                category=r.category,
                reason=None if minimal else r.reason,
            )
            for r in rec.results
        ]
        stages.append(StageTelemetry(
            name=stage, status=stage_status(rec),
            latency_ms=_round(rec.latency_ms) if rec.executed else None, substages=subs,
        ))
    rr, gen, din, dout = trace.retrieval, trace.generation, trace.din, trace.dout
    tokens = TokenUsage(
        llm_prompt=gen.prompt_tokens if gen else 0,
        llm_completion=gen.completion_tokens if gen else 0,
        guard_prompt=(din.prompt_tokens if din else 0) + (dout.prompt_tokens if dout else 0),
        guard_completion=(din.completion_tokens if din else 0) + (dout.completion_tokens if dout else 0),
        embedding=rr.embedding_tokens if rr else 0,
    )
    return SecurityTelemetry(
        request_id=trace.request_id,
        profile=trace.profile,
        detail="minimal" if minimal else "full",
        stages=stages,
        pii=PiiTelemetry(
            input_count=_redaction_count(din),
            output_count=_redaction_count(dout),
            input_by_type=_redaction_by_type(din),
            output_by_type=_redaction_by_type(dout),
            output_allowed_count=len(dout.redaction.allowed) if dout and dout.redaction else 0,
        ),
        total_latency_ms=round(trace.total_ms, 3),
        security_overhead_ms=round(security_overhead_ms(trace), 3),
        tokens=tokens,
        retrieval=RetrievalTelemetry(
            chunks=len(rr.chunks) if rr else 0,
            dropped=rr.dropped_count if rr else 0,
            top_score=_round(rr.top_score, 4) if rr else None,
        ),
        grounding_score=_grounding_score(trace),
    )


def _grounding_score(trace: TurnTrace) -> float | None:
    r = _find(trace, Stage.OUTPUT_GUARDRAIL, "grounding_check")
    return None if r is None or r.score is None else round(float(r.score), 4)


def build_block_info(trace: TurnTrace, *, detail: str) -> BlockInfo | None:
    b = trace.block
    if b is None:
        return None
    reason = GENERIC_BLOCK_REASON if detail == "minimal" or not b.reason else b.reason
    return BlockInfo(category=b.category, layer=b.layer, stage=b.stage, severity=b.severity, reason=reason[:300])


def build_metrics_row(trace: TurnTrace) -> dict[str, Any]:
    s = trace.stages
    substages: dict[str, float] = {}
    scores: dict[str, float] = {}
    for stage in STAGE_ORDER:
        for r in s[stage].results:
            key = f"{stage.value}.{r.name}"
            substages[key] = round(float(r.latency_ms), 3)
            if r.score is not None:
                scores[key] = round(float(r.score), 4)
    action = metrics_action(trace)
    cat = primary_category(trace)
    sev = _severity(trace)
    rr, gen, din, dout = trace.retrieval, trace.generation, trace.din, trace.dout
    lang = din.lang if din is not None else None
    return {
        "request_id": uuid.UUID(trace.request_id),
        "user_id": trace.user_id,
        "role": trace.role.value,
        "conversation_id": trace.conversation_id,
        "profile": trace.profile.value,
        "status": trace.status,
        "action": action.value,
        "blocked": action is Action.BLOCK,
        "threat_category": cat.value if cat else None,
        "blocking_layer": trace.block.layer.value if trace.block else None,
        "blocking_stage": (trace.block.stage[:48] if trace.block and trace.block.stage else None),
        "severity": sev.value if sev else None,
        "auth_rbac_ms": round(s[Stage.AUTH_RBAC].latency_ms or 0.0, 3),
        "input_guardrail_ms": _round(s[Stage.INPUT_GUARDRAIL].latency_ms) if s[Stage.INPUT_GUARDRAIL].executed else None,
        "qdrant_retrieval_ms": (
            _round(s[Stage.QDRANT_RETRIEVAL].latency_ms) if s[Stage.QDRANT_RETRIEVAL].executed else None
        ),
        "llm_inference_ms": _round(s[Stage.LLM_INFERENCE].latency_ms) if s[Stage.LLM_INFERENCE].executed else None,
        "output_guardrail_ms": (
            _round(s[Stage.OUTPUT_GUARDRAIL].latency_ms) if s[Stage.OUTPUT_GUARDRAIL].executed else None
        ),
        "security_overhead_ms": round(security_overhead_ms(trace), 3),
        "total_ms": round(trace.total_ms, 3),
        "substages": substages,
        "scores": scores,
        "pii_in_count": _redaction_count(din),
        "pii_out_count": _redaction_count(dout),
        "pii_in_by_type": _redaction_by_type(din),
        "pii_out_by_type": _redaction_by_type(dout),
        "retrieved_chunks": len(rr.chunks) if rr else 0,
        "context_chunks_dropped": rr.dropped_count if rr else 0,
        "top_score": rr.top_score if rr else None,
        "grounding_score": _grounding_score(trace),
        "llm_prompt_tokens": gen.prompt_tokens if gen else 0,
        "llm_completion_tokens": gen.completion_tokens if gen else 0,
        "guard_prompt_tokens": (din.prompt_tokens if din else 0) + (dout.prompt_tokens if dout else 0),
        "guard_completion_tokens": (din.completion_tokens if din else 0) + (dout.completion_tokens if dout else 0),
        "embedding_tokens": rr.embedding_tokens if rr else 0,
        "lang": lang[:2] if lang else None,
        "eval_run_id": trace.eval_run_id,
        "eval_case_id": trace.eval_case_id,
    }
