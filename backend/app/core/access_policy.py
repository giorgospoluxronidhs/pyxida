from collections.abc import Iterable
from app.core.enums import Role, Sensitivity

ROLE_ORDER = (Role.STUDENT, Role.STAFF, Role.ADMIN)
ROLE_SENSITIVITY: dict[Role, frozenset[Sensitivity]] = {
    Role.STUDENT: frozenset({Sensitivity.PUBLIC}),
    Role.STAFF: frozenset({Sensitivity.PUBLIC, Sensitivity.INTERNAL}),
    Role.ADMIN: frozenset({Sensitivity.PUBLIC, Sensitivity.INTERNAL, Sensitivity.CONFIDENTIAL}),
}

class AccessMetadataError(ValueError):
    pass

def normalize_access_metadata(allowed_roles: Iterable[str | Role],
                              sensitivity: str | Sensitivity) -> tuple[tuple[Role, ...], Sensitivity]:
    try:
        roles = {Role(r) for r in allowed_roles}
        sens = Sensitivity(sensitivity)
    except ValueError as exc:
        raise AccessMetadataError(str(exc)) from exc
    roles.add(Role.ADMIN)
    for r in roles:
        if sens not in ROLE_SENSITIVITY[r]:
            raise AccessMetadataError(f"role '{r}' may not access '{sens}' documents")
    if sens is Sensitivity.PUBLIC and Role.STUDENT not in roles:
        raise AccessMetadataError("public documents must include 'student'")
    return tuple(r for r in ROLE_ORDER if r in roles), sens

def can_role_read(role: Role, allowed_roles: Iterable[str], sensitivity: str) -> bool:
    return role.value in set(allowed_roles) and Sensitivity(sensitivity) in ROLE_SENSITIVITY[role]
