from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response, status

from app.api.deps import get_user_service
from app.core.enums import Role
from app.schemas.common import Page
from app.schemas.user import UserAdminOut, UserCreate, UserUpdate
from app.security.dependencies import CurrentUser, require_permission
from app.security.rbac import Permission
from app.services.user_service import UserService

router = APIRouter(prefix="/admin/users", tags=["admin"])
_admin = require_permission(Permission.USER_MANAGE)


@router.get("", response_model=Page[UserAdminOut])
async def list_users(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=100_000),
    role: Role | None = Query(None),
    _user: CurrentUser = Depends(_admin),
    service: UserService = Depends(get_user_service),
) -> Page[UserAdminOut]:
    return await service.list_users(role=role, limit=limit, offset=offset)


@router.post("", response_model=UserAdminOut, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate,
    user: CurrentUser = Depends(_admin),
    service: UserService = Depends(get_user_service),
) -> UserAdminOut:
    return await service.create_user(body, user)


@router.patch("/{user_id}", response_model=UserAdminOut)
async def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    user: CurrentUser = Depends(_admin),
    service: UserService = Depends(get_user_service),
) -> UserAdminOut:
    return await service.update_user(user_id, body, user)


@router.post("/{user_id}/unlock", status_code=status.HTTP_204_NO_CONTENT)
async def unlock_user(
    user_id: uuid.UUID,
    user: CurrentUser = Depends(_admin),
    service: UserService = Depends(get_user_service),
) -> Response:
    await service.unlock(user_id, user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{user_id}/revoke-sessions", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_sessions(
    user_id: uuid.UUID,
    user: CurrentUser = Depends(_admin),
    service: UserService = Depends(get_user_service),
) -> Response:
    await service.revoke_sessions(user_id, user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
