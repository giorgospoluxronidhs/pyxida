"""Knowledge-base seeding (R6): WS2 manifest + ingestion engine, WS1 persistence + audit.

Idempotent: a seed document is re-ingested only if its bytes or access metadata
changed, it previously failed, or its vectors are missing from Qdrant. Seed
documents whose file disappeared are deleted (vectors first). A session-level
``pg_try_advisory_lock`` on a dedicated connection prevents concurrent seeding when
the backend is scaled (risk 24); it is released explicitly on the same connection.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.ai.contracts import AIEngines, KBEntry, SourceDocument
from app.ai.errors import AIEngineError, ManifestError
from app.core.config import Settings
from app.core.enums import AuditEventType, Severity
from app.models.document import Document
from app.repositories.document_repo import DocumentRepository
from app.services.audit_service import AuditService
from app.services.document_service import (
    apply_report,
    ingest_audit_metadata,
    quarantine_audit_metadata,
    quarantine_rows,
)

logger = logging.getLogger("app.kb_seed")

KB_SEED_LOCK_KEY = 7316402220
EntryLoader = Callable[[Path], list[KBEntry]]


def default_entry_loader(kb_dir: Path) -> list[KBEntry]:
    from app.ai.ingestion.manifest import load_kb_entries

    return load_kb_entries(kb_dir)


@dataclass(slots=True)
class SeedSummary:
    ingested: int = 0
    unchanged: int = 0
    deleted: int = 0
    failed: int = 0
    quarantined_chunks: int = 0
    skipped_locked: bool = False
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "ingested": self.ingested, "unchanged": self.unchanged, "deleted": self.deleted, "failed": self.failed,
            "quarantined_chunks": self.quarantined_chunks, "skipped_locked": self.skipped_locked,
            "errors": self.errors[:20],
        }


class KBSeedError(RuntimeError):
    pass


class KBSeedService:
    def __init__(
        self,
        db_engine: AsyncEngine,
        session_factory: async_sessionmaker[AsyncSession],
        engines: AIEngines,
        settings: Settings,
        audit: AuditService,
        *,
        entry_loader: EntryLoader | None = None,
    ) -> None:
        self.db_engine = db_engine
        self.session_factory = session_factory
        self.engines = engines
        self.settings = settings
        self.audit = audit
        self.load_entries = entry_loader or default_entry_loader

    async def run(self, *, force: bool = False) -> SeedSummary:
        summary = SeedSummary()
        async with self.db_engine.connect() as lock_conn:
            got = (await lock_conn.execute(
                text("SELECT pg_try_advisory_lock(:k)"), {"k": KB_SEED_LOCK_KEY}
            )).scalar_one()
            await lock_conn.commit()
            if not got:
                logger.info("knowledge-base seeding already running elsewhere; skipping")
                summary.skipped_locked = True
                return summary
            try:
                await self._run_locked(summary, force=force)
            finally:
                await lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": KB_SEED_LOCK_KEY})
                await lock_conn.commit()
        logger.info("knowledge-base seeding finished", extra={k: v for k, v in summary.as_dict().items()
                                                               if k != "errors"})
        return summary

    async def _run_locked(self, summary: SeedSummary, *, force: bool) -> None:
        kb_dir = Path(self.settings.kb_dir)
        if not await asyncio.to_thread(kb_dir.is_dir):
            msg = f"knowledge base directory not found: {kb_dir}"
            if self.settings.kb_seed_strict:
                raise KBSeedError(msg)
            logger.warning(msg)
            summary.errors.append(msg)
            return
        try:
            entries = await asyncio.to_thread(self.load_entries, kb_dir)
        except ManifestError as exc:
            if self.settings.kb_seed_strict:
                raise KBSeedError(f"manifest error: {exc}") from exc
            logger.error("knowledge-base manifest error; seeding skipped", extra={"detail": str(exc)[:500]})
            summary.errors.append(f"manifest: {str(exc)[:200]}")
            return

        wanted_sources = {f"kb/{e.rel_path}" for e in entries}
        for entry in entries:
            try:
                await self._seed_entry(entry, summary, force=force)
            except Exception as exc:
                summary.failed += 1
                summary.errors.append(f"{entry.rel_path}: {type(exc).__name__}")
                logger.exception("seeding failed for a knowledge-base document", extra={"rel_path": entry.rel_path})
                if self.settings.kb_seed_strict:
                    raise KBSeedError(f"failed to seed {entry.rel_path}") from exc

        # Remove seed documents whose files were removed from the knowledge base.
        async with self.session_factory() as session:
            stale = [d for d in await DocumentRepository(session).list_seed() if d.source not in wanted_sources]
        for doc in stale:
            try:
                await self._delete_seed(doc.id, doc.source)
                summary.deleted += 1
            except Exception:
                summary.errors.append(f"{doc.source}: delete failed")
                logger.exception("could not delete stale seed document", extra={"source": doc.source})

    async def _delete_seed(self, doc_id: uuid.UUID, source: str) -> None:
        removed = await self.engines.ingestion.delete_document(str(doc_id))
        async with self.session_factory() as session:
            await DocumentRepository(session).delete(doc_id)
            await session.commit()
        await self.audit.log(
            AuditEventType.DOCUMENT_DELETED, username="system",
            metadata={"doc_id": str(doc_id), "source": source, "origin": "seed", "points_deleted": removed,
                      "reason": "removed_from_kb"},
        )

    async def _seed_entry(self, entry: KBEntry, summary: SeedSummary, *, force: bool) -> None:
        content = await asyncio.to_thread(Path(entry.abs_path).read_bytes)
        sha256 = hashlib.sha256(content).hexdigest()
        source = f"kb/{entry.rel_path}"
        roles = [r.value for r in entry.allowed_roles]
        doc_id = uuid.UUID(entry.doc_id)
        async with self.session_factory() as session:
            repo = DocumentRepository(session)
            doc = await repo.get_seed_by_source(source)
            if doc is not None and doc.id != doc_id:
                # Deterministic ids changed (should not happen); replace the row.
                await self.engines.ingestion.delete_document(str(doc.id))
                await repo.delete(doc.id)
                await session.commit()
                doc = None
            if doc is not None and not force and await self._is_current(doc, sha256, roles, entry):
                summary.unchanged += 1
                return
            now = datetime.now(UTC)
            if doc is None:
                doc = Document(id=doc_id, origin="seed", source=source, created_at=now)
                repo.add(doc)
            doc.title = entry.title[:255]
            doc.filename = Path(entry.rel_path).name[:255]
            doc.media_type = entry.media_type
            doc.sha256 = sha256
            doc.allowed_roles = roles
            doc.sensitivity = entry.sensitivity.value
            doc.lang = entry.lang[:8]
            doc.status = "processing"
            doc.error_code = None
            doc.uploaded_by = None
            doc.updated_at = now
            await session.commit()

            source_doc = SourceDocument(
                doc_id=str(doc_id), title=doc.title, source=source, filename=doc.filename, content=content,
                media_type=entry.media_type, allowed_roles=entry.allowed_roles, sensitivity=entry.sensitivity,
                lang=entry.lang, origin="seed", ingested_by="system",
            )
            try:
                report = await self.engines.ingestion.ingest(source_doc)
            except AIEngineError as exc:
                doc.status = "failed"
                doc.error_code = (exc.code or "ingestion_error")[:64]
                doc.updated_at = datetime.now(UTC)
                await session.commit()
                summary.failed += 1
                summary.errors.append(f"{entry.rel_path}: {exc.code}")
                logger.warning("seed document failed to ingest",
                               extra={"rel_path": entry.rel_path, "code": exc.code})
                if self.settings.kb_seed_strict:
                    raise KBSeedError(f"failed to ingest {entry.rel_path}") from exc
                return

            apply_report(doc, report)
            await repo.replace_quarantine(doc.id, quarantine_rows(doc.id, report))
            await session.commit()
            summary.ingested += 1
            summary.quarantined_chunks += len(report.quarantined)
            await self.audit.log(
                AuditEventType.DOCUMENT_INGESTED, username="system", metadata=ingest_audit_metadata(doc, report)
            )
            if report.quarantined:
                await self.audit.log(
                    AuditEventType.DOCUMENT_QUARANTINED, severity=Severity.HIGH, username="system",
                    metadata=quarantine_audit_metadata(doc, report),
                )

    async def _is_current(self, doc: Document, sha256: str, roles: list[str], entry: KBEntry) -> bool:
        if doc.sha256 != sha256 or sorted(doc.allowed_roles) != sorted(roles):
            return False
        if doc.sensitivity != entry.sensitivity.value or doc.title != entry.title[:255] or doc.lang != entry.lang[:8]:
            return False
        if doc.status not in ("indexed", "partially_quarantined", "quarantined"):
            return False
        if doc.chunks_indexed > 0:
            try:
                points = await self.engines.ingestion.count_points(str(doc.id))
            except AIEngineError:
                return True  # cannot verify now; do not re-embed blindly
            if points < doc.chunks_indexed:
                return False
        return True
