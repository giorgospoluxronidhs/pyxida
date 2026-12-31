from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import EmailStr, Field

from app.core.enums import Role
from app.schemas.common import APIModel, StrictInput


class UserOut(APIModel):
    id: uuid.UUID
    username: str
    display_name: str
    role: Role
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None


class UserAdminOut(UserOut):
    email: str | None
    is_demo: bool
    locked_until: datetime | None
    failed_login_count: int
    updated_at: datetime


class UserCreate(StrictInput):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9._-]+$")
    password: str = Field(min_length=1, max_length=256)  # PASSWORD_MIN_LENGTH enforced in the service
    display_name: str = Field(min_length=1, max_length=128)
    role: Role
    email: EmailStr | None = None


class UserUpdate(StrictInput):
    role: Role | None = None
    is_active: bool | None = None
    display_name: str | None = Field(default=None, min_length=1, max_length=128)
