from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status

from app.api.deps import get_document_service
from app.schemas.common import Page
from app.schemas.document import DocumentIngestResponse, DocumentOut, QuarantinedChunkOut
from app.security.dependencies import CurrentUser, require_permission
from app.security.rbac import Permission
from app.services.document_service import DocumentService

router = APIRouter(prefix="/documents", tags=["documents"])


@router.get("", response_model=Page[DocumentOut])
async def list_documents(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=100_000),
    user: CurrentUser = Depends(require_permission(Permission.DOCUMENT_READ)),
    service: DocumentService = Depends(get_document_service),
) -> Page[DocumentOut]:
    return await service.list(user, limit=limit, offset=offset)


@router.post("", response_model=DocumentIngestResponse, status_code=status.HTTP_201_CREATED)
async def upload_document(
    file: UploadFile = File(...),
    title: str | None = Form(None, max_length=255),
    allowed_roles: str | None = Form(None, max_length=64),
    sensitivity: str | None = Form(None, max_length=16),
    lang: str | None = Form(None, max_length=8),
    user: CurrentUser = Depends(require_permission(Permission.DOCUMENT_UPLOAD)),
    service: DocumentService = Depends(get_document_service),
) -> DocumentIngestResponse:
    return await service.upload(
        user, file, title=title, allowed_roles=allowed_roles, sensitivity=sensitivity, lang=lang
    )


@router.get("/quarantine", response_model=Page[QuarantinedChunkOut])
async def list_quarantine(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=100_000),
    user: CurrentUser = Depends(require_permission(Permission.QUARANTINE_READ)),
    service: DocumentService = Depends(get_document_service),
) -> Page[QuarantinedChunkOut]:
    return await service.quarantine(user, limit=limit, offset=offset)


@router.get("/{document_id}", response_model=DocumentOut)
async def get_document(
    document_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.DOCUMENT_READ)),
    service: DocumentService = Depends(get_document_service),
) -> DocumentOut:
    return await service.get(document_id, user)


@router.delete("/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_document(
    document_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.DOCUMENT_DELETE)),
    service: DocumentService = Depends(get_document_service),
) -> Response:
    await service.delete(document_id, user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
