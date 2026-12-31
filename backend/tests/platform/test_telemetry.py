import uuid

from app.ai.contracts import GuardrailDecision, PIIEntity, RedactionResult, StageResult
from app.core.enums import (
    STAGE_ORDER,
    Action,
    PIIType,
    Role,
    SecurityProfile,
    Severity,
    Stage,
    StageStatus,
    ThreatCategory,
)
from app.services.telemetry import (
    BlockRecord,
    TurnTrace,
    build_block_info,
    build_metrics_row,
    build_telemetry,
    metrics_action,
    primary_category,
    security_overhead_ms,
    stage_status,
)

ENT = PIIEntity(PIIType.EMAIL, 0, 5, 1.0, "regex", "abc")


def trace() -> TurnTrace:
    return TurnTrace(request_id=str(uuid.uuid4()), profile=SecurityProfile.FULL, role=Role.STUDENT,
                     user_id=uuid.uuid4())


def test_skipped_pass_flag_block():
    t = trace()
    assert stage_status(t.stages[Stage.LLM_INFERENCE]).value == "skipped"
    t.set_stage(Stage.AUTH_RBAC, latency_ms=2, results=[StageResult("jwt_verify", StageStatus.PASS, 1)])
    assert stage_status(t.stages[Stage.AUTH_RBAC]) is StageStatus.PASS
    t.set_stage(Stage.INPUT_GUARDRAIL, latency_ms=2, results=[StageResult("moderation", StageStatus.ERROR, 1)])
    assert stage_status(t.stages[Stage.INPUT_GUARDRAIL]) is StageStatus.FLAG
    t.set_stage(Stage.OUTPUT_GUARDRAIL, latency_ms=2, results=[], action=Action.REDACT)
    assert stage_status(t.stages[Stage.OUTPUT_GUARDRAIL]) is StageStatus.FLAG
    t.set_stage(Stage.QDRANT_RETRIEVAL, latency_ms=2, results=[], blocked=True)
    assert stage_status(t.stages[Stage.QDRANT_RETRIEVAL]) is StageStatus.BLOCK


def test_overhead_formula_and_five_stages():
    t = trace()
    t.set_stage(Stage.AUTH_RBAC, latency_ms=3.0, results=[])
    t.set_stage(Stage.INPUT_GUARDRAIL, latency_ms=10.0, results=[])
    t.set_stage(Stage.QDRANT_RETRIEVAL, latency_ms=50.0, results=[
        StageResult("embedding", StageStatus.PASS, 30.0), StageResult("vector_search", StageStatus.PASS, 15.0),
        StageResult("rbac_postfilter", StageStatus.PASS, 1.5), StageResult("context_scan", StageStatus.PASS, 2.5)])
    t.set_stage(Stage.LLM_INFERENCE, latency_ms=900.0, results=[])
    t.set_stage(Stage.OUTPUT_GUARDRAIL, latency_ms=20.0, results=[])
    assert security_overhead_ms(t) == 3 + 10 + 20 + 1.5 + 2.5
    t.total_ms = 1000.0
    tel = build_telemetry(t, detail="full")
    assert [s.name for s in tel.stages] == list(STAGE_ORDER)
    assert tel.security_overhead_ms == 37.0
    row = build_metrics_row(t)
    assert row["security_overhead_ms"] == 37.0 and row["substages"]["qdrant_retrieval.context_scan"] == 2.5


def test_skipped_stage_columns_are_null():
    t = trace()
    t.set_stage(Stage.AUTH_RBAC, latency_ms=1.0, results=[])
    row = build_metrics_row(t)
    assert row["input_guardrail_ms"] is None and row["llm_inference_ms"] is None
    assert row["action"] == "allow" and row["blocked"] is False


def test_primary_category_order():
    t = trace()
    t.set_stage(Stage.INPUT_GUARDRAIL, latency_ms=1, results=[
        StageResult("pii_redaction", StageStatus.FLAG, 1, category=ThreatCategory.PII_LEAK),
        StageResult("heuristic_detector", StageStatus.FLAG, 1, category=ThreatCategory.TOXICITY_TONE)])
    assert primary_category(t) is ThreatCategory.TOXICITY_TONE  # input PII ignored
    t.set_stage(Stage.QDRANT_RETRIEVAL, latency_ms=1, results=[StageResult("context_scan", StageStatus.FLAG, 1)])
    assert primary_category(t) is ThreatCategory.INDIRECT_INJECTION
    t.dout = GuardrailDecision(Stage.OUTPUT_GUARDRAIL, Action.REDACT, "x", [], 1,
                               redaction=RedactionResult("x", [ENT]))
    assert primary_category(t) is ThreatCategory.PII_LEAK
    t.block = BlockRecord(ThreatCategory.JAILBREAK, Stage.INPUT_GUARDRAIL, "llm_classifier", Severity.HIGH, "r")
    assert primary_category(t) is ThreatCategory.JAILBREAK
    assert metrics_action(t) is Action.BLOCK
    row = build_metrics_row(t)
    assert row["blocked"] is True and row["action"] == "block" and row["blocking_layer"] == "input_guardrail"


def test_input_only_pii_has_no_category_but_redact_action():
    t = trace()
    t.din = GuardrailDecision(Stage.INPUT_GUARDRAIL, Action.REDACT, "x", [], 1,
                              redaction=RedactionResult("x", [ENT]))
    assert primary_category(t) is None
    assert metrics_action(t) is Action.REDACT


def test_minimal_detail_hides_scores_and_reasons():
    t = trace()
    t.set_stage(Stage.INPUT_GUARDRAIL, latency_ms=1, results=[
        StageResult("heuristic_detector", StageStatus.BLOCK, 1, score=0.9, reason="rule EN-PI-001")], blocked=True)
    t.block = BlockRecord(ThreatCategory.PROMPT_INJECTION, Stage.INPUT_GUARDRAIL, "heuristic_detector",
                          Severity.HIGH, "rule EN-PI-001")
    tel = build_telemetry(t, detail="minimal")
    sub = tel.stages[1].substages[0]
    assert tel.detail == "minimal" and sub.score is None and sub.reason is None
    assert "EN-PI" not in build_block_info(t, detail="minimal").reason
    assert build_block_info(t, detail="full").reason == "rule EN-PI-001"
