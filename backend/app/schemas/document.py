from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from app.core.enums import Role, Sensitivity
from app.schemas.common import APIModel


class UploaderRef(APIModel):
    id: uuid.UUID
    username: str


class DocumentOut(APIModel):
    id: uuid.UUID
    title: str
    source: str
    filename: str
    media_type: str
    sha256: str
    allowed_roles: list[Role]
    sensitivity: Sensitivity
    lang: str
    origin: Literal["seed", "upload"]
    status: Literal["processing", "indexed", "partially_quarantined", "quarantined", "failed"]
    chunks_total: int
    chunks_indexed: int
    chunks_quarantined: int
    char_count: int
    page_count: int | None
    uploaded_by: UploaderRef | None
    created_at: datetime
    last_ingested_at: datetime | None


class QuarantinedChunkOut(APIModel):
    id: int
    document_id: uuid.UUID
    document_title: str
    chunk_index: int
    score: float
    matched_rules: list[str]
    preview: str
    created_at: datetime


class QuarantinedItem(APIModel):
    chunk_index: int
    score: float
    matched_rules: list[str]


class IngestReportOut(APIModel):
    chunks_total: int
    chunks_indexed: int
    chunks_quarantined: int
    quarantined: list[QuarantinedItem]
    duration_ms: float


class DocumentIngestResponse(APIModel):
    document: DocumentOut
    report: IngestReportOut
