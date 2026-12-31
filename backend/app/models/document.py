from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CHAR, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, func, text
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

DOCUMENT_STATUSES = ("processing", "indexed", "partially_quarantined", "quarantined", "failed")


class Document(Base):
    __tablename__ = "documents"
    __table_args__ = (
        CheckConstraint("media_type IN ('text/plain','text/markdown','application/pdf')", name="media_type"),
        CheckConstraint(
            "cardinality(allowed_roles) >= 1 AND allowed_roles <@ ARRAY['student','staff','admin']::varchar[] "
            "AND 'admin' = ANY(allowed_roles)",
            name="allowed_roles",
        ),
        CheckConstraint("sensitivity IN ('public','internal','confidential')", name="sensitivity"),
        CheckConstraint("origin IN ('seed','upload')", name="origin"),
        CheckConstraint(
            "status IN ('processing','indexed','partially_quarantined','quarantined','failed')", name="status"
        ),
        Index("uq_documents_seed_source", "source", unique=True, postgresql_where=text("origin = 'seed'")),
        Index("ix_documents_sha256", "sha256"),
        Index("ix_documents_allowed_roles", "allowed_roles", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    media_type: Mapped[str] = mapped_column(String(64), nullable=False)
    sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    allowed_roles: Mapped[list[str]] = mapped_column(ARRAY(String(16)), nullable=False)
    sensitivity: Mapped[str] = mapped_column(String(16), nullable=False)
    lang: Mapped[str] = mapped_column(String(8), nullable=False, server_default=text("'el'"), default="el")
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    chunks_total: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    chunks_indexed: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    chunks_quarantined: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    char_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"), default=0)
    page_count: Mapped[int | None] = mapped_column(Integer)
    error_code: Mapped[str | None] = mapped_column(String(64))
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    last_ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
