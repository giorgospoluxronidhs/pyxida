from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

_F = Float(precision=53)


def _jsonb_obj() -> Any:
    return mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"), default=dict)


class RequestMetric(Base):
    __tablename__ = "request_metrics"
    __table_args__ = (
        CheckConstraint("profile IN ('baseline','heuristic','full')", name="profile"),
        CheckConstraint("status IN ('answered','blocked','no_context','error')", name="status"),
        CheckConstraint("action IN ('allow','redact','block')", name="action"),
        CheckConstraint("blocked = (action = 'block')", name="ck_rm_blocked_action"),
        Index("ix_rm_created", text("created_at DESC")),
        Index("ix_rm_cat_created", "threat_category", text("created_at DESC"),
              postgresql_where=text("threat_category IS NOT NULL")),
        Index("ix_rm_role_created", "role", text("created_at DESC")),
        Index("ix_rm_eval_run", "eval_run_id", postgresql_where=text("eval_run_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    request_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    conversation_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    profile: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(8), nullable=False)
    blocked: Mapped[bool] = mapped_column(Boolean, nullable=False)
    threat_category: Mapped[str | None] = mapped_column(String(32))
    blocking_layer: Mapped[str | None] = mapped_column(String(32))
    blocking_stage: Mapped[str | None] = mapped_column(String(48))
    severity: Mapped[str | None] = mapped_column(String(16))
    auth_rbac_ms: Mapped[float] = mapped_column(_F, nullable=False)
    input_guardrail_ms: Mapped[float | None] = mapped_column(_F)
    qdrant_retrieval_ms: Mapped[float | None] = mapped_column(_F)
    llm_inference_ms: Mapped[float | None] = mapped_column(_F)
    output_guardrail_ms: Mapped[float | None] = mapped_column(_F)
    security_overhead_ms: Mapped[float] = mapped_column(_F, nullable=False)
    total_ms: Mapped[float] = mapped_column(_F, nullable=False)
    substages: Mapped[dict[str, Any]] = _jsonb_obj()
    scores: Mapped[dict[str, Any]] = _jsonb_obj()
    pii_in_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    pii_out_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    pii_in_by_type: Mapped[dict[str, Any]] = _jsonb_obj()
    pii_out_by_type: Mapped[dict[str, Any]] = _jsonb_obj()
    retrieved_chunks: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    context_chunks_dropped: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    top_score: Mapped[float | None] = mapped_column(_F)
    grounding_score: Mapped[float | None] = mapped_column(_F)
    llm_prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    llm_completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    guard_prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    guard_completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    embedding_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    lang: Mapped[str | None] = mapped_column(String(2))
    eval_run_id: Mapped[str | None] = mapped_column(String(64))
    eval_case_id: Mapped[str | None] = mapped_column(String(64))
