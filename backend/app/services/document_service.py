"""Document upload / listing / deletion, persisting results of the WS2 ingestion engine (R6)."""
from __future__ import annotations

import hashlib
import logging
import re
import unicodedata
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import PurePosixPath

from fastapi import UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.contracts import AIEngines, IngestionReport, MediaType, SourceDocument
from app.ai.errors import AIEngineError, DocumentParseError, UnsupportedDocumentError
from app.core.access_policy import AccessMetadataError, normalize_access_metadata
from app.core.config import Settings
from app.core.enums import AuditEventType, Role, Sensitivity, Severity
from app.core.errors import (
    DocumentNotFoundError,
    DocumentParseAppError,
    DuplicateDocumentError,
    PayloadTooLargeError,
    PermissionDeniedError,
    RateLimitedError,
    UnsupportedMediaTypeError,
    ValidationAppError,
    map_ai_error,
)
from app.models.document import Document
from app.models.quarantined_chunk import QuarantinedChunkRow
from app.repositories.document_repo import DocumentRepository
from app.schemas.common import Page
from app.schemas.document import (
    DocumentIngestResponse,
    DocumentOut,
    IngestReportOut,
    QuarantinedChunkOut,
    QuarantinedItem,
    UploaderRef,
)
from app.security.dependencies import CurrentUser
from app.security.rate_limit import RateLimiter
from app.security.sanitize import strip_control
from app.services.audit_service import AuditService

logger = logging.getLogger("app.documents")

MediaDetector = Callable[[str, bytes], MediaType]
QUARANTINE_CONTENT_MAX = 4000
QUARANTINE_PREVIEW = 300
DEFAULT_UPLOAD_ROLES = ("staff", "admin")
DEFAULT_UPLOAD_SENSITIVITY = "internal"
_FILENAME_SAFE = re.compile(r"[^\w.\-]+", re.UNICODE)


def default_media_detector(filename: str, content: bytes) -> MediaType:
    from app.ai.ingestion.loaders import detect_media_type

    return detect_media_type(filename, content)


def sanitize_filename(name: str | None) -> str:
    raw = PurePosixPath((name or "").replace("\\", "/")).name
    raw = unicodedata.normalize("NFKC", strip_control(raw)).strip().strip(".")
    cleaned = _FILENAME_SAFE.sub("_", raw)[:200].strip("._")
    return cleaned


def document_status(chunks_total: int, chunks_indexed: int, chunks_quarantined: int) -> str:
    if chunks_total <= 0:
        return "failed"
    if chunks_quarantined > 0 and chunks_indexed == 0:
        return "quarantined"
    if chunks_quarantined > 0:
        return "partially_quarantined"
    return "indexed"


def quarantine_rows(doc_id: uuid.UUID, report: IngestionReport) -> list[QuarantinedChunkRow]:
    rows = []
    seen: set[int] = set()
    for q in report.quarantined:
        if q.chunk_index in seen:
            continue
        seen.add(q.chunk_index)
        rows.append(QuarantinedChunkRow(
            document_id=doc_id, chunk_index=q.chunk_index,
            content=q.text.replace("\x00", "")[:QUARANTINE_CONTENT_MAX],
            score=float(q.score), matched_rules=[str(r)[:64] for r in q.matched_rules][:50],
        ))
    return rows


def apply_report(doc: Document, report: IngestionReport) -> None:
    doc.chunks_total = report.chunks_total
    doc.chunks_indexed = report.chunks_indexed
    doc.chunks_quarantined = len(report.quarantined)
    doc.char_count = report.char_count
    doc.page_count = report.page_count
    doc.status = document_status(doc.chunks_total, doc.chunks_indexed, doc.chunks_quarantined)
    doc.error_code = "empty_document" if doc.status == "failed" else None
    now = datetime.now(UTC)
    doc.last_ingested_at = now
    doc.updated_at = now


def report_out(report: IngestionReport) -> IngestReportOut:
    return IngestReportOut(
        chunks_total=report.chunks_total, chunks_indexed=report.chunks_indexed,
        chunks_quarantined=len(report.quarantined),
        quarantined=[
            QuarantinedItem(chunk_index=q.chunk_index, score=round(float(q.score), 4), matched_rules=list(q.matched_rules))
            for q in report.quarantined
        ],
        duration_ms=round(float(report.duration_ms), 3),
    )


def document_out(doc: Document, uploader_username: str | None) -> DocumentOut:
    return DocumentOut(
        id=doc.id, title=doc.title, source=doc.source, filename=doc.filename, media_type=doc.media_type,
        sha256=doc.sha256, allowed_roles=list(doc.allowed_roles), sensitivity=doc.sensitivity,  # type: ignore[arg-type]
        lang=doc.lang, origin=doc.origin, status=doc.status,  # type: ignore[arg-type]
        chunks_total=doc.chunks_total, chunks_indexed=doc.chunks_indexed, chunks_quarantined=doc.chunks_quarantined,
        char_count=doc.char_count, page_count=doc.page_count,
        uploaded_by=UploaderRef(id=doc.uploaded_by, username=uploader_username)
        if doc.uploaded_by and uploader_username else None,
        created_at=doc.created_at, last_ingested_at=doc.last_ingested_at,
    )


def ingest_audit_metadata(doc: Document, report: IngestionReport) -> dict[str, object]:
    return {
        "doc_id": str(doc.id), "source": doc.source, "sha256": doc.sha256, "origin": doc.origin,
        "allowed_roles": list(doc.allowed_roles), "sensitivity": doc.sensitivity, "status": doc.status,
        "chunks_total": report.chunks_total, "chunks_indexed": report.chunks_indexed,
        "chunks_quarantined": len(report.quarantined), "embedding_tokens": report.embedding_tokens,
    }


def quarantine_audit_metadata(doc: Document, report: IngestionReport) -> dict[str, object]:
    rules = sorted({r for q in report.quarantined for r in q.matched_rules})
    return {
        "doc_id": str(doc.id), "source": doc.source, "count": len(report.quarantined),
        "chunk_indexes": [q.chunk_index for q in report.quarantined][:50], "matched_rules": rules[:50],
        "max_score": max((float(q.score) for q in report.quarantined), default=0.0),
    }


class DocumentService:
    def __init__(
        self,
        session: AsyncSession,
        engines: AIEngines,
        settings: Settings,
        audit: AuditService,
        rate_limiter: RateLimiter,
        *,
        media_detector: MediaDetector | None = None,
    ) -> None:
        self.session = session
        self.engines = engines
        self.settings = settings
        self.audit = audit
        self.rate_limiter = rate_limiter
        self.detect = media_detector or default_media_detector
        self.docs = DocumentRepository(session)

    # ── read ────────────────────────────────────────────────────────────────
    async def list(self, user: CurrentUser, *, limit: int, offset: int) -> Page[DocumentOut]:
        rows, total = await self.docs.list_visible(user.role, limit=limit, offset=offset)
        return Page[DocumentOut](
            items=[document_out(d, u) for d, u in rows], total=total, limit=limit, offset=offset
        )

    async def get(self, doc_id: uuid.UUID, user: CurrentUser) -> DocumentOut:
        found = await self.docs.get_visible(doc_id, user.role)
        if found is None:
            raise DocumentNotFoundError()
        return document_out(*found)

    async def quarantine(self, user: CurrentUser, *, limit: int, offset: int) -> Page[QuarantinedChunkOut]:
        rows, total = await self.docs.list_quarantine(user.role, limit=limit, offset=offset)
        items = [
            QuarantinedChunkOut(
                id=q.id, document_id=q.document_id, document_title=title, chunk_index=q.chunk_index,
                score=round(float(q.score), 4), matched_rules=list(q.matched_rules),
                preview=strip_control(q.content)[:QUARANTINE_PREVIEW], created_at=q.created_at,
            )
            for q, title in rows
        ]
        return Page[QuarantinedChunkOut](items=items, total=total, limit=limit, offset=offset)

    # ── upload ──────────────────────────────────────────────────────────────
    async def _read_capped(self, file: UploadFile) -> bytes:
        cap = self.settings.max_upload_mb * 1024 * 1024
        buf = bytearray()
        while True:
            chunk = await file.read(64 * 1024)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > cap:
                raise PayloadTooLargeError(f"The file exceeds the {self.settings.max_upload_mb} MB limit.")
        return bytes(buf)

    def _access_metadata(
        self, user: CurrentUser, allowed_roles: str | None, sensitivity: str | None
    ) -> tuple[tuple[Role, ...], Sensitivity]:
        roles_raw = [r.strip().lower() for r in (allowed_roles or "").split(",") if r.strip()]
        if not roles_raw:
            roles_raw = list(DEFAULT_UPLOAD_ROLES)
        sens_raw = (sensitivity or DEFAULT_UPLOAD_SENSITIVITY).strip().lower()
        try:
            roles, sens = normalize_access_metadata(roles_raw, sens_raw)
        except AccessMetadataError as exc:
            raise ValidationAppError(
                "The document access metadata is inconsistent.",
                details=[{"loc": ["body", "allowed_roles"], "msg": str(exc)[:200], "type": "access_metadata"}],
            ) from None
        return roles, sens

    async def upload(
        self,
        user: CurrentUser,
        file: UploadFile,
        *,
        title: str | None,
        allowed_roles: str | None,
        sensitivity: str | None,
        lang: str | None,
    ) -> DocumentIngestResponse:
        quota = await self.rate_limiter.check_upload(user.id)
        if not quota.allowed:
            await self.audit.log(
                AuditEventType.RATE_LIMITED, user=user,
                metadata={"scope": "upload", "limit": quota.limit, "window_s": quota.window_s},
            )
            raise RateLimitedError(headers=quota.headers())

        roles, sens = self._access_metadata(user, allowed_roles, sensitivity)
        if user.role is Role.STAFF and sens is Sensitivity.CONFIDENTIAL:
            await self.audit.log(
                AuditEventType.RBAC_DENIED, severity=Severity.MEDIUM, user=user,
                metadata={"reason": "role", "action": "upload_confidential"},
            )
            raise PermissionDeniedError("Staff may not upload confidential documents.")
        lang_v = (lang or "el").strip().lower()
        if lang_v not in ("el", "en"):
            raise ValidationAppError(details=[{"loc": ["body", "lang"], "msg": "must be 'el' or 'en'", "type": "enum"}])

        filename = sanitize_filename(file.filename)
        if not filename:
            raise ValidationAppError(details=[{"loc": ["body", "file"], "msg": "missing filename", "type": "missing"}])
        content = await self._read_capped(file)
        if not content:
            raise ValidationAppError(details=[{"loc": ["body", "file"], "msg": "empty file", "type": "empty"}])
        try:
            media_type = self.detect(filename, content)
        except UnsupportedDocumentError:
            raise UnsupportedMediaTypeError() from None

        clean_title = " ".join(strip_control(title or "").split())[:255] or PurePosixPath(filename).stem[:255]
        sha256 = hashlib.sha256(content).hexdigest()
        if await self.docs.find_by_sha256(sha256) is not None:
            raise DuplicateDocumentError()

        now = datetime.now(UTC)
        doc = Document(
            id=uuid.uuid4(), title=clean_title, source=f"upload/{filename}", filename=filename,
            media_type=media_type, sha256=sha256, allowed_roles=[r.value for r in roles], sensitivity=sens.value,
            lang=lang_v, origin="upload", status="processing", uploaded_by=user.id, created_at=now, updated_at=now,
        )
        self.docs.add(doc)
        await self.session.commit()

        source_doc = SourceDocument(
            doc_id=str(doc.id), title=doc.title, source=doc.source, filename=filename, content=content,
            media_type=media_type, allowed_roles=roles, sensitivity=sens, lang=lang_v, origin="upload",
            ingested_by=user.username,
        )
        try:
            report = await self.engines.ingestion.ingest(source_doc)
        except AIEngineError as exc:
            await self._cleanup_failed(doc)
            if isinstance(exc, DocumentParseError):
                raise DocumentParseAppError() from None
            raise map_ai_error(exc) from None
        except Exception:
            await self._cleanup_failed(doc)
            raise

        apply_report(doc, report)
        if doc.status == "failed":
            await self._cleanup_failed(doc)
            raise DocumentParseAppError("The document contains no extractable text.")
        await self.docs.replace_quarantine(doc.id, quarantine_rows(doc.id, report))
        await self.session.commit()

        await self.audit.log(AuditEventType.DOCUMENT_INGESTED, user=user, metadata=ingest_audit_metadata(doc, report))
        if report.quarantined:
            await self.audit.log(
                AuditEventType.DOCUMENT_QUARANTINED, severity=Severity.HIGH, user=user,
                metadata=quarantine_audit_metadata(doc, report),
            )
        return DocumentIngestResponse(document=document_out(doc, user.username), report=report_out(report))

    async def _cleanup_failed(self, doc: Document) -> None:
        doc_id = doc.id  # capture before rollback expires the instance
        await self.session.rollback()
        try:
            await self.engines.ingestion.delete_document(str(doc_id))
        except Exception:  # noqa: BLE001
            logger.warning("could not delete vector points of a failed upload", extra={"doc_id": str(doc_id)})
        await self.docs.delete(doc_id)
        await self.session.commit()

    # ── delete ──────────────────────────────────────────────────────────────
    async def delete(self, doc_id: uuid.UUID, user: CurrentUser) -> None:
        found = await self.docs.get_visible(doc_id, user.role)
        if found is None:
            raise DocumentNotFoundError()
        doc, _ = found
        if user.role is not Role.ADMIN and doc.uploaded_by != user.id:
            await self.audit.log(
                AuditEventType.RBAC_DENIED, severity=Severity.MEDIUM, user=user,
                metadata={"reason": "role", "action": "document_delete", "resource_id": str(doc_id)},
            )
            raise PermissionDeniedError("Staff may only delete documents they uploaded.")
        removed = await self.engines.ingestion.delete_document(str(doc.id))  # Qdrant first
        meta = {"doc_id": str(doc.id), "source": doc.source, "origin": doc.origin, "points_deleted": removed}
        await self.docs.delete(doc.id)
        await self.session.commit()
        await self.audit.log(AuditEventType.DOCUMENT_DELETED, user=user, metadata=meta)
