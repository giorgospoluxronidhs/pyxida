"""Central RBAC permission matrix (DESIGN.md §5.3).

``document:delete`` is granted to staff, but the service layer additionally
restricts staff to documents they uploaded themselves.
"""
from __future__ import annotations

from enum import StrEnum

from app.core.enums import Role


class Permission(StrEnum):
    CHAT_USE = "chat:use"
    CONVERSATION_OWN = "conversation:own"
    DOCUMENT_READ = "document:read"
    DOCUMENT_UPLOAD = "document:upload"
    DOCUMENT_DELETE = "document:delete"
    QUARANTINE_READ = "quarantine:read"
    USER_MANAGE = "user:manage"
    METRICS_READ = "metrics:read"
    AUDIT_READ = "audit:read"


PERMISSION_MATRIX: dict[Role, frozenset[Permission]] = {
    Role.STUDENT: frozenset({Permission.CHAT_USE, Permission.CONVERSATION_OWN}),
    Role.STAFF: frozenset({
        Permission.CHAT_USE, Permission.CONVERSATION_OWN, Permission.DOCUMENT_READ, Permission.DOCUMENT_UPLOAD,
        Permission.DOCUMENT_DELETE, Permission.QUARANTINE_READ,
    }),
    Role.ADMIN: frozenset(Permission),
}

# Permissions that staff hold only for objects they own (enforced in services).
OWN_ONLY: dict[Role, frozenset[Permission]] = {Role.STAFF: frozenset({Permission.DOCUMENT_DELETE})}


def has_permission(role: Role, *perms: Permission) -> bool:
    granted = PERMISSION_MATRIX.get(role, frozenset())
    return all(p in granted for p in perms)
