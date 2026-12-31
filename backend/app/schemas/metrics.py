from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from app.core.enums import Role, SecurityProfile, Stage, ThreatCategory
from app.schemas.chat import TokenUsage
from app.schemas.common import APIModel

WindowLabel = Literal["1h", "24h", "7d", "30d", "all"]


class WindowOut(APIModel):
    label: WindowLabel
    from_: datetime | None = Field(serialization_alias="from")
    to: datetime


class RequestsSummary(APIModel):
    total: int
    answered: int
    blocked: int
    no_context: int
    errors: int
    redacted: int
    block_rate: float
    redaction_rate: float


class CategoryStat(APIModel):
    category: ThreatCategory
    blocked: int
    flagged: int
    block_rate: float
    share_of_blocked: float


class LayerStat(APIModel):
    layer: Stage
    blocked: int


class ProfileStat(APIModel):
    profile: SecurityProfile
    total: int
    blocked: int


class PiiSummary(APIModel):
    input_total: int
    output_total: int
    input_requests: int
    output_requests: int
    input_request_rate: float
    output_request_rate: float
    input_by_type: dict[str, int]
    output_by_type: dict[str, int]


class LatencyStat(APIModel):
    mean_ms: float | None
    p50_ms: float | None
    p95_ms: float | None
    n: int


class StageLatency(LatencyStat):
    stage: Stage


class OverheadLatency(LatencyStat):
    share_of_total: float | None


class SubstageLatency(LatencyStat):
    name: str


class LatencySummary(APIModel):
    stages: list[StageLatency]
    total: LatencyStat
    security_overhead: OverheadLatency
    substages: list[SubstageLatency]


class RbacSummary(APIModel):
    allowed: int
    denied: int
    denial_rate: float
    ownership_denials: int
    denied_by_role: dict[Role, int]


class AuditSummary(APIModel):
    total: int
    by_severity: dict[str, int]
    by_role: dict[str, int]
    by_event_type: dict[str, int]


class MetricsSummary(APIModel):
    window: WindowOut
    exclude_eval: bool
    requests: RequestsSummary
    by_category: list[CategoryStat]
    by_layer: list[LayerStat]
    by_profile: list[ProfileStat]
    pii: PiiSummary
    latency: LatencySummary
    rbac: RbacSummary
    audit: AuditSummary
    tokens: TokenUsage
    generated_at: datetime


class TimeseriesPoint(APIModel):
    ts: datetime
    total: int
    blocked: int
    redacted: int
    pii_in: int
    pii_out: int
    mean_total_ms: float | None


class Timeseries(APIModel):
    bucket: Literal["minute", "hour", "day"]
    points: list[TimeseriesPoint]


class GuardsConfig(APIModel):
    moderation: bool
    llm_classifier: bool
    tone_judge: bool
    grounding_mode: Literal["flag", "block", "off"]
    link_policy: bool
    fail_closed: bool
    datamarking: bool
    ner: bool


class LimitsConfig(APIModel):
    max_input_chars: int
    chat_per_minute: int
    chat_per_day: int
    max_upload_mb: int


class RagConfig(APIModel):
    top_k: int
    min_score: float


class ModelsConfig(APIModel):
    chat: str
    guard: str
    embedding: str
    moderation: str


class EncryptionConfig(APIModel):
    algorithm: Literal["AES-256-GCM"] = "AES-256-GCM"
    active_key_id: str
    key_count: int


class AuditConfig(APIModel):
    chain: Literal["HMAC-SHA256"] = "HMAC-SHA256"


class SecurityConfigOut(APIModel):
    environment: str
    default_profile: SecurityProfile
    eval_mode_enabled: bool
    demo_mode: bool
    telemetry_detail: Literal["full", "minimal"]
    guards: GuardsConfig
    limits: LimitsConfig
    rag: RagConfig
    models: ModelsConfig
    encryption: EncryptionConfig
    audit: AuditConfig
