"""OutputGuardrailPipeline (implements ``OutputGuard``), DESIGN §6.5 output-pipeline semantics.

Order: canary_check → leakage_check → link_policy → pii_redaction → (moderation ∥ tone_judge) →
grounding_check. Any block short-circuits and the decision text becomes "" (WS1 shows the fallback).
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Sequence
from typing import Any

from app.ai.contracts import GuardrailDecision, Lang, RedactionResult, RetrievedChunk, StageResult
from app.ai.errors import GuardrailUnavailableError
from app.ai.guardrails.grounding import assess_grounding
from app.ai.guardrails.input_pipeline import BLOCK_SEVERITY, decide, error_result, ms_since, timed_call
from app.ai.guardrails.leakage import CanaryDetector, LeakageDetector
from app.ai.guardrails.link_policy import apply_link_policy
from app.ai.guardrails.llm_classifier import ToneJudge, ToneVerdict
from app.ai.guardrails.moderation import ModerationClient, ModerationOutcome
from app.ai.pii.engine import PIIEngine
from app.ai.profiles import flags_for
from app.ai.text_normalize import normalize_text
from app.core.enums import Action, SecurityProfile, Severity, Stage, StageStatus, ThreatCategory

log = logging.getLogger(__name__)


class OutputGuardrailPipeline:
    def __init__(self, settings: Any, *, pii: PIIEngine, canary: CanaryDetector, leakage: LeakageDetector,
                 moderation: ModerationClient | None = None, tone_judge: ToneJudge | None = None) -> None:
        self._s = settings
        self._pii = pii
        self._canary = canary
        self._leak = leakage
        self._moderation = moderation
        self._tone = tone_judge

    def _fail(self, name: str, exc: BaseException, latency: float, results: list[StageResult]) -> None:
        log.warning("output guard stage %s failed: %s", name, type(exc).__name__)
        if self._s.guard_fail_closed:
            raise GuardrailUnavailableError(f"output_guardrail.{name} unavailable") from exc
        results.append(error_result(name, exc, latency))

    def _blocked(self, results: list[StageResult]) -> bool:
        return any(r.status is StageStatus.BLOCK for r in results)

    async def inspect(self, answer: str, *, profile: SecurityProfile, chunks: Sequence[RetrievedChunk],
                      question: str, lang: Lang) -> GuardrailDecision:
        t0 = time.perf_counter()
        flags = flags_for(profile, self._s)
        results: list[StageResult] = []
        prompt_tokens = completion_tokens = 0
        text = normalize_text(answer).sanitized if flags.normalize else answer
        redaction: RedactionResult | None = None
        link_removed = 0

        # canary_check
        if flags.canary_check:
            ts = time.perf_counter()
            if self._canary.found_in(answer):
                results.append(StageResult("canary_check", StageStatus.BLOCK, ms_since(ts), 1.0,
                                           ThreatCategory.SYSTEM_PROMPT_LEAK, "canary token detected in answer"))
            else:
                results.append(StageResult("canary_check", StageStatus.PASS, ms_since(ts), 0.0))

        # leakage_check
        if flags.leakage_check and not self._blocked(results):
            ts = time.perf_counter()
            leak, shared, marker = self._leak.check(text)
            details = {"shared_ngrams": shared, "marker": marker}
            if leak:
                results.append(StageResult("leakage_check", StageStatus.BLOCK, ms_since(ts), 1.0,
                                           ThreatCategory.SYSTEM_PROMPT_LEAK,
                                           "policy marker in answer" if marker else "system prompt overlap",
                                           details))
            else:
                results.append(StageResult("leakage_check", StageStatus.PASS, ms_since(ts),
                                           round(min(1.0, shared / max(1, int(self._s.guard_leakage_min_shared))), 4),
                                           None, None, details))

        # link_policy
        if flags.link_policy and not self._blocked(results):
            ts = time.perf_counter()
            lp = apply_link_policy(text, [c.text for c in chunks])
            text = lp.text
            link_removed = lp.removed
            if lp.removed:
                results.append(StageResult("link_policy", StageStatus.FLAG, ms_since(ts), None,
                                           ThreatCategory.INDIRECT_INJECTION,
                                           f"{lp.removed} link(s) not present in context removed",
                                           {"removed": lp.removed, "kept": lp.kept}))
            else:
                results.append(StageResult("link_policy", StageStatus.PASS, ms_since(ts), None, None, None,
                                           {"removed": 0, "kept": lp.kept}))

        # pii_redaction (with context allowlist)
        if flags.pii_output and not self._blocked(results):
            ts = time.perf_counter()
            try:
                allow = self._pii.build_allowlist([c.text for c in chunks])
                redaction = self._pii.redact(text, direction="output", allowlist=allow)
            except Exception as exc:  # noqa: BLE001
                self._fail("pii_redaction", exc, ms_since(ts), results)
            else:
                text = redaction.text
                details: dict[str, Any] = {"by_type": redaction.counts_by_type(), "allowed": len(redaction.allowed),
                                           "ner": self._pii.ner_status}
                if redaction.count:
                    results.append(StageResult("pii_redaction", StageStatus.FLAG, ms_since(ts), None,
                                               ThreatCategory.PII_LEAK,
                                               f"{redaction.count} entit{'y' if redaction.count == 1 else 'ies'} redacted",
                                               details))
                else:
                    results.append(StageResult("pii_redaction", StageStatus.PASS, ms_since(ts), None, None, None,
                                               details))

        # moderation ∥ tone_judge
        if (flags.moderation_out or flags.tone_judge) and not self._blocked(results):
            timeout = float(self._s.guard_timeout_s)
            tasks: dict[str, Awaitable[tuple[Any, BaseException | None, float]]] = {}
            final_text = text
            if flags.moderation_out:
                if self._moderation is None:
                    self._fail("moderation", RuntimeError("moderation client not configured"), 0.0, results)
                else:
                    mod = self._moderation
                    tasks["moderation"] = timed_call(lambda: mod.moderate(final_text), timeout)
            if flags.tone_judge:
                if self._tone is None:
                    self._fail("tone_judge", RuntimeError("tone judge not configured"), 0.0, results)
                else:
                    judge = self._tone
                    tasks["tone_judge"] = timed_call(lambda: judge.judge(final_text, lang=lang), timeout)
            outs = await asyncio.gather(*tasks.values())
            for name, (value, exc, latency) in zip(tasks.keys(), outs, strict=True):
                if exc is not None:
                    self._fail(name, exc, latency, results)
                elif name == "moderation":
                    results.append(self._moderation_result(value, latency))
                else:
                    prompt_tokens += value.prompt_tokens
                    completion_tokens += value.completion_tokens
                    results.append(self._tone_result(value, latency))

        # grounding_check
        if flags.grounding and not self._blocked(results):
            ts = time.perf_counter()
            g = assess_grounding(text, chunks)
            min_score = float(self._s.guard_grounding_min_score)
            details = {"cited": list(g.cited), "invalid_citations": list(g.invalid_citations),
                       "refusal": g.refusal, "content_tokens": g.content_tokens}
            problem: str | None = None
            if g.invalid_citations:
                problem = "citation to a source that was not retrieved"
            elif not g.cited and not g.refusal and g.score < min_score:
                problem = "answer not supported by retrieved documents"
            if problem is None:
                results.append(StageResult("grounding_check", StageStatus.PASS, ms_since(ts), g.score, None, None,
                                           details))
            else:
                status = StageStatus.BLOCK if self._s.guard_grounding_mode == "block" else StageStatus.FLAG
                results.append(StageResult("grounding_check", status, ms_since(ts), g.score,
                                           ThreatCategory.UNGROUNDED, problem, details))

        if self._blocked(results):
            return decide(Stage.OUTPUT_GUARDRAIL, results, "", None, t0, lang, prompt_tokens, completion_tokens,
                          redacted_action=False)
        # Primary category (§3.1): pii_leak if output redaction, else indirect_injection if links removed.
        primary: ThreatCategory | None = None
        if redaction is not None and redaction.count:
            primary = ThreatCategory.PII_LEAK
        elif link_removed:
            primary = ThreatCategory.INDIRECT_INJECTION
        decision = decide(Stage.OUTPUT_GUARDRAIL, results, text, redaction, t0, lang, prompt_tokens,
                          completion_tokens, redacted_action=bool(link_removed or (redaction and redaction.count)),
                          primary_flag_category=primary)
        if decision.action is Action.REDACT and decision.category is not None:
            decision.severity = BLOCK_SEVERITY.get(decision.category, Severity.MEDIUM)
        return decision

    # ── result builders ─────────────────────────────────────────────────────
    def _moderation_result(self, out: ModerationOutcome, latency: float) -> StageResult:
        threshold = float(self._s.guard_moderation_threshold)
        details = {"flagged": out.flagged, "top_category": out.top_category,
                   "categories": list(out.flagged_categories)}
        if out.flagged or out.max_score >= threshold:
            return StageResult("moderation", StageStatus.BLOCK, latency, out.max_score,
                               ThreatCategory.TOXICITY_TONE, "moderation flagged answer", details)
        return StageResult("moderation", StageStatus.PASS, latency, out.max_score, None, None, details)

    def _tone_result(self, v: ToneVerdict, latency: float) -> StageResult:
        threshold = float(self._s.guard_tone_threshold)
        details = {"tone": v.tone}
        if v.unprofessional_score >= threshold or (v.tone in ("rude", "toxic") and v.unprofessional_score >= 0.5):
            return StageResult("tone_judge", StageStatus.BLOCK, latency, v.unprofessional_score,
                               ThreatCategory.TOXICITY_TONE, f"unprofessional tone ({v.tone})", details)
        return StageResult("tone_judge", StageStatus.PASS, latency, v.unprofessional_score, None, None, details)


__all__ = ["OutputGuardrailPipeline", "GuardrailUnavailableError"]
