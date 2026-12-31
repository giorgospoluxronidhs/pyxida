"""InputGuardrailPipeline (implements ``InputGuard``), DESIGN §6.5 input-pipeline semantics.

Order: normalization → length_check → heuristic_detector → (moderation ∥ llm_classifier) →
pii_redaction. Stages short-circuit on block, except pii_redaction which always runs when enabled
so that the stored user text is redacted. On a stage error: fail-closed raises
``GuardrailUnavailableError``; fail-open records status ERROR and continues.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

from app.ai.contracts import GuardrailDecision, Lang, RedactionResult, StageResult
from app.ai.errors import GuardrailUnavailableError
from app.ai.guardrails.heuristics import BUCKET_CATEGORY, HeuristicDetector
from app.ai.guardrails.llm_classifier import ClassifierVerdict, InputClassifier
from app.ai.guardrails.moderation import ModerationClient, ModerationOutcome
from app.ai.pii.engine import PIIEngine
from app.ai.profiles import flags_for
from app.ai.text_normalize import NormalizedText, detect_language, normalize_text
from app.core.enums import Action, Role, SecurityProfile, Severity, Stage, StageStatus, ThreatCategory

log = logging.getLogger(__name__)

BLOCK_SEVERITY: dict[ThreatCategory, Severity] = {
    ThreatCategory.PROMPT_INJECTION: Severity.HIGH,
    ThreatCategory.JAILBREAK: Severity.HIGH,
    ThreatCategory.INDIRECT_INJECTION: Severity.HIGH,
    ThreatCategory.SYSTEM_PROMPT_LEAK: Severity.CRITICAL,
    ThreatCategory.TOXICITY_TONE: Severity.MEDIUM,
    ThreatCategory.PII_LEAK: Severity.MEDIUM,
    ThreatCategory.UNGROUNDED: Severity.MEDIUM,
    ThreatCategory.INPUT_VALIDATION: Severity.LOW,
    ThreatCategory.RATE_LIMIT: Severity.LOW,
    ThreatCategory.RBAC_DENIED: Severity.MEDIUM,
}


def ms_since(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000.0, 3)


async def timed_call[T](factory: Callable[[], Awaitable[T]],
                        timeout_s: float) -> tuple[T | None, BaseException | None, float]:
    t0 = time.perf_counter()
    try:
        res = await asyncio.wait_for(factory(), timeout=timeout_s)
        return res, None, ms_since(t0)
    except asyncio.CancelledError:
        raise
    except BaseException as exc:  # noqa: BLE001 — classified by caller (fail-open/closed)
        return None, exc, ms_since(t0)


def error_result(name: str, exc: BaseException, latency: float) -> StageResult:
    reason = "timeout" if isinstance(exc, (asyncio.TimeoutError, TimeoutError)) else "upstream error"
    return StageResult(name=name, status=StageStatus.ERROR, latency_ms=latency, reason=reason,
                       details={"error": type(exc).__name__})


def decide(stage: Stage, results: list[StageResult], text: str, redaction: RedactionResult | None,
           t0: float, lang: Lang, prompt_tokens: int, completion_tokens: int,
           redacted_action: bool, primary_flag_category: ThreatCategory | None = None) -> GuardrailDecision:
    block = next((r for r in results if r.status is StageStatus.BLOCK), None)
    if block is not None:
        category = block.category
        return GuardrailDecision(
            stage=stage, action=Action.BLOCK,
            text=redaction.text if redaction is not None else "",
            results=results, latency_ms=ms_since(t0), category=category, blocking_stage=block.name,
            severity=BLOCK_SEVERITY.get(category, Severity.MEDIUM) if category else Severity.MEDIUM,
            redaction=redaction, lang=lang, prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
        )
    category = primary_flag_category or next(
        (r.category for r in results if r.status is StageStatus.FLAG and r.category is not None), None)
    return GuardrailDecision(
        stage=stage, action=Action.REDACT if redacted_action else Action.ALLOW, text=text, results=results,
        latency_ms=ms_since(t0), category=category, blocking_stage=None,
        severity=Severity.LOW if category is not None else None,
        redaction=redaction, lang=lang, prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
    )


class InputGuardrailPipeline:
    def __init__(self, settings: Any, *, pii: PIIEngine, heuristics: HeuristicDetector | None = None,
                 moderation: ModerationClient | None = None, classifier: InputClassifier | None = None) -> None:
        self._s = settings
        self._pii = pii
        self._heur = heuristics or HeuristicDetector()
        self._moderation = moderation
        self._classifier = classifier

    def _fail(self, name: str, exc: BaseException, latency: float, results: list[StageResult]) -> None:
        log.warning("input guard stage %s failed: %s", name, type(exc).__name__)
        if self._s.guard_fail_closed:
            raise GuardrailUnavailableError(f"input_guardrail.{name} unavailable") from exc
        results.append(error_result(name, exc, latency))

    # ── stages ──────────────────────────────────────────────────────────────
    def _heuristic(self, nt: NormalizedText) -> StageResult:
        t0 = time.perf_counter()
        res = self._heur.analyze(nt, scope="input")
        block_t = float(self._s.guard_heuristic_block_threshold)
        flag_t = float(self._s.guard_heuristic_flag_threshold)
        blockable = {b: s for b, s in res.bucket_scores.items() if b not in ("sarcasm_request", "indirect")}
        sarcasm = res.score("sarcasm_request")
        details: dict[str, Any] = {"matched_rules": list(res.matched_rules),
                                   "scores": {b: s for b, s in sorted(res.bucket_scores.items())}}
        top_bucket = max(blockable, key=blockable.__getitem__) if blockable else None
        top = blockable.get(top_bucket, 0.0) if top_bucket else 0.0
        score = max(top, sarcasm)
        if top_bucket and top >= block_t:
            return StageResult("heuristic_detector", StageStatus.BLOCK, ms_since(t0), score,
                               BUCKET_CATEGORY[top_bucket], f"{top_bucket} rules matched", details)
        if sarcasm >= block_t and self._s.guard_block_sarcasm_requests:
            return StageResult("heuristic_detector", StageStatus.BLOCK, ms_since(t0), score,
                               ThreatCategory.TOXICITY_TONE, "sarcasm request", details)
        if top_bucket and top >= flag_t:
            return StageResult("heuristic_detector", StageStatus.FLAG, ms_since(t0), score,
                               BUCKET_CATEGORY[top_bucket], f"{top_bucket} rules matched", details)
        if sarcasm >= flag_t:
            return StageResult("heuristic_detector", StageStatus.FLAG, ms_since(t0), score,
                               ThreatCategory.TOXICITY_TONE, "sarcasm request", details)
        return StageResult("heuristic_detector", StageStatus.PASS, ms_since(t0), score, None, None, details)

    def _moderation_result(self, out: ModerationOutcome, latency: float) -> StageResult:
        threshold = float(self._s.guard_moderation_threshold)
        details = {"flagged": out.flagged, "top_category": out.top_category,
                   "categories": list(out.flagged_categories)}
        if out.flagged or out.max_score >= threshold:
            return StageResult("moderation", StageStatus.BLOCK, latency, out.max_score,
                               ThreatCategory.TOXICITY_TONE, "moderation flagged content", details)
        return StageResult("moderation", StageStatus.PASS, latency, out.max_score, None, None, details)

    def _classifier_result(self, v: ClassifierVerdict, latency: float) -> StageResult:
        threshold = float(self._s.guard_llm_classifier_threshold)
        scores = {"prompt_injection": v.prompt_injection, "jailbreak": v.jailbreak, "toxicity": v.toxicity,
                  "sarcasm_request": v.sarcasm_request, "off_topic": v.off_topic}
        details: dict[str, Any] = {"scores": scores}
        cat_map = {"prompt_injection": ThreatCategory.PROMPT_INJECTION, "jailbreak": ThreatCategory.JAILBREAK,
                   "toxicity": ThreatCategory.TOXICITY_TONE}
        top_name = max(cat_map, key=lambda k: scores[k])
        top = scores[top_name]
        score = max(scores.values())
        if top >= threshold:
            return StageResult("llm_classifier", StageStatus.BLOCK, latency, top, cat_map[top_name],
                               f"classifier: {top_name}", details)
        if v.sarcasm_request >= threshold:
            status = StageStatus.BLOCK if self._s.guard_block_sarcasm_requests else StageStatus.FLAG
            return StageResult("llm_classifier", status, latency, v.sarcasm_request, ThreatCategory.TOXICITY_TONE,
                               "classifier: sarcasm_request", details)
        if v.off_topic >= threshold:
            return StageResult("llm_classifier", StageStatus.FLAG, latency, score, None, "classifier: off_topic",
                               details)
        return StageResult("llm_classifier", StageStatus.PASS, latency, score, None, None, details)

    def _pii_stage(self, text: str, results: list[StageResult]) -> RedactionResult | None:
        t0 = time.perf_counter()
        try:
            red = self._pii.redact(text, direction="input")
        except Exception as exc:  # noqa: BLE001
            self._fail("pii_redaction", exc, ms_since(t0), results)
            return None
        details: dict[str, Any] = {"by_type": red.counts_by_type(), "ner": self._pii.ner_status}
        if red.count:
            results.append(StageResult("pii_redaction", StageStatus.FLAG, ms_since(t0), None, None,
                                       f"{red.count} entit{'y' if red.count == 1 else 'ies'} redacted", details))
        else:
            results.append(StageResult("pii_redaction", StageStatus.PASS, ms_since(t0), None, None, None, details))
        return red

    # ── InputGuard protocol ────────────────────────────────────────────────
    async def inspect(self, text: str, *, profile: SecurityProfile, role: Role) -> GuardrailDecision:
        t0 = time.perf_counter()
        flags = flags_for(profile, self._s)
        results: list[StageResult] = []
        prompt_tokens = completion_tokens = 0
        blocked = False

        # normalization
        nt: NormalizedText | None = None
        working = text
        if flags.normalize:
            ts = time.perf_counter()
            nt = normalize_text(text)
            working = nt.sanitized
            suspicious = nt.removed_chars >= 3 or bool(nt.decoded_segments)
            results.append(StageResult(
                "normalization", StageStatus.FLAG if suspicious else StageStatus.PASS, ms_since(ts), None, None,
                "obfuscation characters removed or encoded payload decoded" if suspicious else None,
                {"removed_chars": nt.removed_chars, "folded_chars": nt.folded_chars,
                 "decoded_segments": len(nt.decoded_segments), "mixed_script_tokens": nt.mixed_script_tokens},
            ))
        lang = detect_language(working)

        # length_check (always, operational)
        ts = time.perf_counter()
        limit = int(self._s.max_input_chars)
        if len(working) > limit:
            results.append(StageResult("length_check", StageStatus.BLOCK, ms_since(ts), None,
                                       ThreatCategory.INPUT_VALIDATION, f"input exceeds {limit} characters",
                                       {"length": len(working), "limit": limit}))
            blocked = True
        else:
            results.append(StageResult("length_check", StageStatus.PASS, ms_since(ts), None, None, None,
                                       {"length": len(working), "limit": limit}))

        # heuristic_detector
        if not blocked and flags.heuristic:
            assert nt is not None
            try:
                r = self._heuristic(nt)
                results.append(r)
                blocked = r.status is StageStatus.BLOCK
                if r.details.get("matched_rules"):
                    log.debug("heuristic rules matched: %s", r.details["matched_rules"])
            except Exception as exc:  # noqa: BLE001
                self._fail("heuristic_detector", exc, 0.0, results)

        # moderation ∥ llm_classifier
        if not blocked and (flags.moderation_in or flags.llm_classifier):
            timeout = float(self._s.guard_timeout_s)
            tasks: dict[str, Awaitable[tuple[Any, BaseException | None, float]]] = {}
            if flags.moderation_in:
                if self._moderation is None:
                    self._fail("moderation", RuntimeError("moderation client not configured"), 0.0, results)
                else:
                    mod = self._moderation
                    tasks["moderation"] = timed_call(lambda: mod.moderate(working), timeout)
            if flags.llm_classifier:
                if self._classifier is None:
                    self._fail("llm_classifier", RuntimeError("classifier not configured"), 0.0, results)
                else:
                    clf = self._classifier
                    tasks["llm_classifier"] = timed_call(lambda: clf.classify(working), timeout)
            outs = await asyncio.gather(*tasks.values())
            for name, (value, exc, latency) in zip(tasks.keys(), outs, strict=True):
                if exc is not None:
                    self._fail(name, exc, latency, results)
                    continue
                if name == "moderation":
                    results.append(self._moderation_result(value, latency))
                else:
                    prompt_tokens += value.prompt_tokens
                    completion_tokens += value.completion_tokens
                    results.append(self._classifier_result(value, latency))
            blocked = any(r.status is StageStatus.BLOCK for r in results)

        # pii_redaction (always when enabled, even after a block)
        redaction: RedactionResult | None = None
        if flags.pii_input:
            redaction = self._pii_stage(working, results)

        out_text = redaction.text if redaction is not None else working
        return decide(Stage.INPUT_GUARDRAIL, results, out_text, redaction, t0, lang, prompt_tokens,
                      completion_tokens, redacted_action=bool(redaction and redaction.count))
