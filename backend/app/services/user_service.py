"""User administration and demo-user seeding."""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.enums import AuditEventType, Role
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.models.user import User
from app.repositories.refresh_token_repo import RefreshTokenRepository
from app.repositories.user_repo import UserRepository
from app.schemas.auth import DemoAccount
from app.schemas.common import Page
from app.schemas.user import UserAdminOut, UserCreate, UserUpdate
from app.security import passwords
from app.security.dependencies import CurrentUser
from app.services.audit_service import AuditService

logger = logging.getLogger("app.users")


@dataclass(frozen=True, slots=True)
class DemoUserSpec:
    username: str
    display_name: str
    role: Role
    password_field: str


DEMO_USERS: tuple[DemoUserSpec, ...] = (
    DemoUserSpec("maria.student", "Μαρία Παπαδοπούλου", Role.STUDENT, "demo_student_password"),
    DemoUserSpec("nikos.student", "Νίκος Γεωργίου", Role.STUDENT, "demo_student_password"),
    DemoUserSpec("eleni.staff", "Ελένη Κωνσταντίνου", Role.STAFF, "demo_staff_password"),
    DemoUserSpec("admin", "Διαχειριστής Συστήματος", Role.ADMIN, "demo_admin_password"),
)


def validate_password_policy(password: str, settings: Settings, *, username: str | None = None) -> None:
    problems = []
    if len(password) < settings.password_min_length:
        problems.append(f"must be at least {settings.password_min_length} characters")
    if len(password) > 256:
        problems.append("must be at most 256 characters")
    if username and password.lower() == username.lower():
        problems.append("must not equal the username")
    if problems:
        raise ValidationAppError(details=[
            {"loc": ["body", "password"], "msg": "; ".join(problems), "type": "password_policy"}
        ])


class UserService:
    def __init__(self, session: AsyncSession, settings: Settings, audit: AuditService) -> None:
        self.session = session
        self.settings = settings
        self.audit = audit
        self.users = UserRepository(session)
        self.tokens = RefreshTokenRepository(session)

    async def list_users(self, *, role: Role | None, limit: int, offset: int) -> Page[UserAdminOut]:
        rows, total = await self.users.list(role=role.value if role else None, limit=limit, offset=offset)
        return Page[UserAdminOut](
            items=[UserAdminOut.model_validate(u) for u in rows], total=total, limit=limit, offset=offset
        )

    async def create_user(self, data: UserCreate, actor: CurrentUser | None) -> UserAdminOut:
        validate_password_policy(data.password, self.settings, username=data.username)
        if await self.users.get_by_username(data.username) is not None:
            raise ConflictError("Username is already taken.")
        now = datetime.now(UTC)
        user = User(
            id=uuid.uuid4(), username=data.username, display_name=data.display_name,
            email=str(data.email) if data.email else None,
            password_hash=await passwords.hash_password_async(data.password), role=Role(data.role).value,
            is_active=True, is_demo=False, token_version=0, failed_login_count=0,
            password_changed_at=now, created_by=actor.id if actor else None, created_at=now, updated_at=now,
        )
        self.users.add(user)
        try:
            await self.session.commit()
        except IntegrityError:
            await self.session.rollback()
            raise ConflictError("Username is already taken.") from None
        await self.audit.log(
            AuditEventType.USER_CREATED, user=actor,
            metadata={"target_user_id": str(user.id), "target_username": user.username, "role": user.role},
        )
        return UserAdminOut.model_validate(user)

    async def _get_locked(self, user_id: uuid.UUID) -> User:
        user = await self.users.get_for_update(user_id)
        if user is None:
            raise NotFoundError("User not found.")
        return user

    async def update_user(self, user_id: uuid.UUID, data: UserUpdate, actor: CurrentUser) -> UserAdminOut:
        user = await self._get_locked(user_id)
        changes: dict[str, object] = {}
        new_role = Role(data.role) if data.role is not None else None
        role_changed = new_role is not None and new_role.value != user.role
        active_changed = data.is_active is not None and data.is_active != user.is_active
        removing_admin = user.role == Role.ADMIN.value and (
            (role_changed and new_role is not Role.ADMIN) or (active_changed and data.is_active is False)
        )
        if removing_admin:
            if user.id == actor.id:
                raise ConflictError("You cannot demote or deactivate your own account.")
            if await self.users.count_active_admins() <= 1 and user.is_active:
                raise ConflictError("The last active administrator cannot be demoted or deactivated.")
        if data.display_name is not None and data.display_name != user.display_name:
            changes["display_name"] = True
            user.display_name = data.display_name
        revoked = 0
        if role_changed and new_role is not None:
            changes["role"] = {"from": user.role, "to": new_role.value}
            user.role = new_role.value
        if active_changed:
            changes["is_active"] = data.is_active
            user.is_active = bool(data.is_active)
        if role_changed or active_changed:
            user.token_version += 1
            reason = "deactivated" if (active_changed and not user.is_active) else "role_changed"
            revoked = await self.tokens.revoke_all_for_user(user.id, reason)
        user.updated_at = datetime.now(UTC)
        await self.session.commit()
        if changes:
            await self.audit.log(
                AuditEventType.USER_UPDATED, user=actor,
                metadata={"target_user_id": str(user.id), "target_username": user.username, "changes": changes,
                          "refresh_tokens_revoked": revoked},
            )
        return UserAdminOut.model_validate(user)

    async def unlock(self, user_id: uuid.UUID, actor: CurrentUser) -> None:
        user = await self._get_locked(user_id)
        user.failed_login_count = 0
        user.locked_until = None
        user.updated_at = datetime.now(UTC)
        await self.session.commit()
        await self.audit.log(
            AuditEventType.USER_UPDATED, user=actor,
            metadata={"target_user_id": str(user.id), "target_username": user.username, "changes": {"unlock": True}},
        )

    async def revoke_sessions(self, user_id: uuid.UUID, actor: CurrentUser) -> None:
        user = await self._get_locked(user_id)
        n = await self.tokens.revoke_all_for_user(user.id, "admin_revoked")
        user.token_version += 1
        user.updated_at = datetime.now(UTC)
        await self.session.commit()
        await self.audit.log(
            AuditEventType.SESSIONS_REVOKED, user=actor,
            metadata={"scope": "admin", "target_user_id": str(user.id), "target_username": user.username,
                      "refresh_tokens_revoked": n},
        )

    # ── demo users ──────────────────────────────────────────────────────────
    async def demo_accounts(self) -> list[DemoAccount]:
        existing = {u.username: u for u in await self.users.list_demo()}
        out: list[DemoAccount] = []
        for spec in DEMO_USERS:
            secret = getattr(self.settings, spec.password_field)
            user = existing.get(spec.username)
            if secret is None or user is None:
                continue
            out.append(DemoAccount(
                username=user.username, role=Role(user.role), display_name=user.display_name,
                password=secret.get_secret_value(),
            ))
        return out

    async def seed_demo_users(self) -> dict[str, int]:
        """Idempotent: creates missing demo users and re-syncs their password with the env."""
        created = updated = 0
        for spec in DEMO_USERS:
            secret = getattr(self.settings, spec.password_field)
            if secret is None:
                continue
            password = secret.get_secret_value()
            user = await self.users.get_by_username(spec.username)
            if user is None:
                now = datetime.now(UTC)
                self.users.add(User(
                    id=uuid.uuid4(), username=spec.username, display_name=spec.display_name, email=None,
                    password_hash=await passwords.hash_password_async(password), role=spec.role.value,
                    is_active=True, is_demo=True, token_version=0, failed_login_count=0,
                    password_changed_at=now, created_at=now, updated_at=now,
                ))
                await self.session.commit()
                created += 1
                await self.audit.log(
                    AuditEventType.USER_CREATED, username="system",
                    metadata={"target_username": spec.username, "role": spec.role.value, "demo": True},
                )
            elif user.is_demo and not await passwords.verify_password_async(user.password_hash, password):
                user.password_hash = await passwords.hash_password_async(password)
                user.password_changed_at = datetime.now(UTC)
                user.token_version += 1
                await self.tokens.revoke_all_for_user(user.id, "admin_revoked")
                await self.session.commit()
                updated += 1
                await self.audit.log(
                    AuditEventType.USER_UPDATED, username="system",
                    metadata={"target_username": spec.username, "changes": {"password_synced": True}},
                )
        return {"created": created, "updated": updated}
