from __future__ import annotations

import uuid
from typing import Literal

from pydantic import Field

from app.core.enums import ChatStatus, SecurityProfile, Severity, Stage, StageStatus, ThreatCategory
from app.schemas.common import APIModel, StrictInput
from app.schemas.conversation import MessageOut

MAX_REQUEST_CHARS = 20000


class ChatRequest(StrictInput):
    message: str = Field(min_length=1, max_length=MAX_REQUEST_CHARS)
    conversation_id: uuid.UUID | None = None


class SubStageTelemetry(APIModel):
    name: str
    status: StageStatus
    latency_ms: float
    score: float | None
    category: ThreatCategory | None
    reason: str | None


class StageTelemetry(APIModel):
    name: Stage
    status: StageStatus
    latency_ms: float | None
    substages: list[SubStageTelemetry]


class PiiTelemetry(APIModel):
    input_count: int
    output_count: int
    input_by_type: dict[str, int]
    output_by_type: dict[str, int]
    output_allowed_count: int


class TokenUsage(APIModel):
    llm_prompt: int = 0
    llm_completion: int = 0
    guard_prompt: int = 0
    guard_completion: int = 0
    embedding: int = 0


class RetrievalTelemetry(APIModel):
    chunks: int
    dropped: int
    top_score: float | None


class SecurityTelemetry(APIModel):
    request_id: str
    profile: SecurityProfile
    detail: Literal["full", "minimal"]
    stages: list[StageTelemetry]
    pii: PiiTelemetry
    total_latency_ms: float
    security_overhead_ms: float
    tokens: TokenUsage
    retrieval: RetrievalTelemetry
    grounding_score: float | None


class BlockInfo(APIModel):
    category: ThreatCategory
    layer: Stage
    stage: str | None
    severity: Severity
    reason: str


class ChatResponse(APIModel):
    request_id: str
    conversation_id: uuid.UUID
    status: ChatStatus
    user_message: MessageOut
    assistant_message: MessageOut
    block: BlockInfo | None
    security: SecurityTelemetry
