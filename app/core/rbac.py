"""Three-level Role-Based Access Control (RBAC) policy definitions."""

from enum import IntEnum


class AccessLevel(IntEnum):
    """Three-level hierarchical document sensitivity and role clearance."""

    EMPLOYEE = 1  # Level 1: General internal knowledge
    MANAGER = 2   # Level 2: Departmental & operational confidential data
    ADMIN = 3     # Level 3: Restricted executive, security & admin data


ROLE_LEVELS: dict[str, AccessLevel] = {
    "employee": AccessLevel.EMPLOYEE,
    "manager": AccessLevel.MANAGER,
    "admin": AccessLevel.ADMIN,
}

VALID_ROLES: frozenset[str] = frozenset(ROLE_LEVELS.keys())
ASSIGNABLE_ROLES: frozenset[str] = frozenset({"employee", "manager"})

DEFAULT_ALLOWED_ROLES_BY_LEVEL: dict[AccessLevel, list[str]] = {
    AccessLevel.EMPLOYEE: ["employee", "manager", "admin"],
    AccessLevel.MANAGER: ["manager", "admin"],
    AccessLevel.ADMIN: ["admin"],
}


def get_role_level(role: str) -> AccessLevel:
    """Return numeric clearance level for a role name."""
    normalized = role.strip().lower()
    if normalized not in ROLE_LEVELS:
        raise ValueError(f"Unsupported RBAC role: {role!r}")
    return ROLE_LEVELS[normalized]


def default_allowed_roles(access_level: int | AccessLevel) -> list[str]:
    """Return the default roles permitted for a given document access level."""
    level = AccessLevel(access_level)
    return list(DEFAULT_ALLOWED_ROLES_BY_LEVEL[level])


def role_can_access_level(role: str, required_level: int) -> bool:
    """Check whether a role meets or exceeds the required clearance level."""
    return int(get_role_level(role)) >= int(required_level)
