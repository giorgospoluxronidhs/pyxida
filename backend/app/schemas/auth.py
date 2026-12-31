from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.core.enums import Role
from app.schemas.common import APIModel, StrictInput
from app.schemas.user import UserOut


class LoginRequest(StrictInput):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(APIModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: UserOut


class DemoAccount(APIModel):
    username: str
    role: Role
    display_name: str
    password: str
