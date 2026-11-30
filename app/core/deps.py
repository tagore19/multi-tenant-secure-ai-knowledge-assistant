"""FastAPI authentication, RBAC clearance, and RLS-bound DB dependencies."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import AccessLevel, get_role_level
from app.core.rls import apply_rls_context
from app.core.security import get_current_user_claims
from app.database import get_db
from app.models.user import User


def get_authenticated_user(
    token_claims: dict = Depends(get_current_user_claims),
    db: Session = Depends(get_db),
) -> User:
    """Resolve and verify the active user record against JWT claims and token_version."""
    user = db.get(User, token_claims["user_id"])

    if (
        user is None
        or not user.is_active
        or user.tenant_id != token_claims["tenant_id"]
        or user.role != token_claims["role"]
        or user.token_version != token_claims["token_version"]
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User authentication is no longer valid",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


def get_rls_db(
    current_user: User = Depends(get_authenticated_user),
    db: Session = Depends(get_db),
) -> Session:
    """Bind PostgreSQL Row-Level Security (RLS) session context for the current user."""
    apply_rls_context(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        role_level=int(get_role_level(current_user.role)),
    )
    return db


def require_min_role(min_level: AccessLevel) -> Callable[[User], User]:
    """Build a FastAPI dependency enforcing a minimum 3-level RBAC clearance."""

    def _dependency(current_user: User = Depends(get_authenticated_user)) -> User:
        if get_role_level(current_user.role) < min_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient RBAC clearance: requires level {int(min_level)} or higher",
            )
        return current_user

    return _dependency


get_manager_or_admin_user = require_min_role(AccessLevel.MANAGER)
get_admin_user = require_min_role(AccessLevel.ADMIN)
