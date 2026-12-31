from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import Select, and_, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import Role
from app.models.document import Document
from app.models.quarantined_chunk import QuarantinedChunkRow
from app.models.user import User

VISIBLE_STATUSES = ("indexed", "partially_quarantined")


def _visible_to(q: Select, role: Role) -> Select:
    if role is Role.ADMIN:
        return q
    return q.where(Document.allowed_roles.contains([role.value]))  # @> uses the GIN index


class DocumentRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get(self, doc_id: uuid.UUID) -> Document | None:
        return await self.session.get(Document, doc_id)

    async def get_visible(self, doc_id: uuid.UUID, role: Role) -> tuple[Document, str | None] | None:
        q = _visible_to(
            select(Document, User.username).outerjoin(User, User.id == Document.uploaded_by).where(
                Document.id == doc_id
            ),
            role,
        )
        row = (await self.session.execute(q)).first()
        return (row[0], row[1]) if row else None

    async def list_visible(
        self, role: Role, *, limit: int, offset: int
    ) -> tuple[list[tuple[Document, str | None]], int]:
        cq = _visible_to(select(func.count()).select_from(Document), role)
        total = (await self.session.execute(cq)).scalar_one()
        q = _visible_to(
            select(Document, User.username).outerjoin(User, User.id == Document.uploaded_by), role
        ).order_by(Document.created_at.desc(), Document.id).limit(limit).offset(offset)
        rows = (await self.session.execute(q)).all()
        return [(r[0], r[1]) for r in rows], int(total)

    async def find_by_sha256(self, sha256: str) -> Document | None:
        res = await self.session.execute(select(Document).where(Document.sha256 == sha256).limit(1))
        return res.scalar_one_or_none()

    async def get_seed_by_source(self, source: str) -> Document | None:
        res = await self.session.execute(
            select(Document).where(Document.source == source, Document.origin == "seed")
        )
        return res.scalar_one_or_none()

    async def list_seed(self) -> Sequence[Document]:
        res = await self.session.execute(select(Document).where(Document.origin == "seed"))
        return res.scalars().all()

    async def count_indexed(self) -> int:
        res = await self.session.execute(
            select(func.count()).select_from(Document).where(Document.status.in_(VISIBLE_STATUSES))
        )
        return int(res.scalar_one())

    def add(self, doc: Document) -> None:
        self.session.add(doc)

    async def delete(self, doc_id: uuid.UUID) -> None:
        await self.session.execute(delete(Document).where(Document.id == doc_id))

    # ── Quarantine ──────────────────────────────────────────────────────────
    async def replace_quarantine(self, doc_id: uuid.UUID, rows: list[QuarantinedChunkRow]) -> None:
        await self.session.execute(delete(QuarantinedChunkRow).where(QuarantinedChunkRow.document_id == doc_id))
        for r in rows:
            self.session.add(r)

    async def list_quarantine(
        self, role: Role, *, limit: int, offset: int
    ) -> tuple[list[tuple[QuarantinedChunkRow, str]], int]:
        base = select(QuarantinedChunkRow, Document.title).join(
            Document, and_(Document.id == QuarantinedChunkRow.document_id)
        )
        base = _visible_to(base, role)
        cq = _visible_to(
            select(func.count()).select_from(QuarantinedChunkRow).join(
                Document, Document.id == QuarantinedChunkRow.document_id
            ),
            role,
        )
        total = (await self.session.execute(cq)).scalar_one()
        rows = (await self.session.execute(
            base.order_by(QuarantinedChunkRow.created_at.desc(), QuarantinedChunkRow.id.desc())
            .limit(limit).offset(offset)
        )).all()
        return [(r[0], r[1]) for r in rows], int(total)
