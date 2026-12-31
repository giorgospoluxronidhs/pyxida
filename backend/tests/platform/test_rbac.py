import pytest

from app.core.enums import Role
from app.security.rbac import PERMISSION_MATRIX, Permission, has_permission

EXPECTED = {
    Permission.CHAT_USE: (True, True, True),
    Permission.CONVERSATION_OWN: (True, True, True),
    Permission.DOCUMENT_READ: (False, True, True),
    Permission.DOCUMENT_UPLOAD: (False, True, True),
    Permission.DOCUMENT_DELETE: (False, True, True),  # staff: own uploads only (service layer)
    Permission.QUARANTINE_READ: (False, True, True),
    Permission.USER_MANAGE: (False, False, True),
    Permission.METRICS_READ: (False, False, True),
    Permission.AUDIT_READ: (False, False, True),
}


@pytest.mark.parametrize("perm", list(Permission))
def test_matrix(perm):
    for role, expected in zip((Role.STUDENT, Role.STAFF, Role.ADMIN), EXPECTED[perm], strict=True):
        assert has_permission(role, perm) is expected


def test_all_permissions_covered():
    assert set(EXPECTED) == set(Permission)
    assert PERMISSION_MATRIX[Role.ADMIN] == frozenset(Permission)
    assert not has_permission(Role.STUDENT, Permission.CHAT_USE, Permission.USER_MANAGE)
