"""Tenant-scoped user administration and session revocation endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.deps import get_admin_user, get_rls_db
from app.core.security import hash_password
from app.models.user import RefreshToken, User
from app.schemas.user import UserCreate, UserResponse, UserUpdate
from app.services.audit import record_audit_event

router = APIRouter(prefix="/users", tags=["Users & Access Revocation"])


def _get_tenant_user_or_404(db: Session, *, user_id: int, tenant_id: int) -> User:
    user = db.scalar(
        select(User).where(
            User.id == user_id,
            User.tenant_id == tenant_id,
        )
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    return user


def _revoke_user_sessions(db: Session, *, user: User) -> None:
    user.token_version += 1
    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == user.id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(timezone.utc))
    )


@router.get("", response_model=list[UserResponse])
def list_users(
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """List all users belonging to the authenticated admin's tenant."""
    return list(
        db.scalars(
            select(User)
            .where(User.tenant_id == current_user.tenant_id)
            .order_by(User.id.asc())
        ).all()
    )


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    data: UserCreate,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Create an employee or manager user within the admin's tenant."""
    existing_user = db.scalar(select(User).where(User.email == data.email))
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    new_user = User(
        tenant_id=current_user.tenant_id,
        email=data.email,
        full_name=data.full_name,
        password_hash=hash_password(data.password),
        role=data.role,
        is_active=True,
    )
    db.add(new_user)
    db.flush()

    record_audit_event(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        event_type="user_created",
        status="success",
        details=f"created user_id={new_user.id}, role={new_user.role}",
        commit=False,
    )
    db.commit()
    db.refresh(new_user)
    return new_user


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    data: UserUpdate,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Update a tenant user's active status or RBAC role, revoking tokens if deactivated."""
    user = _get_tenant_user_or_404(db, user_id=user_id, tenant_id=current_user.tenant_id)
    if user.role == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot modify another admin",
        )

    if data.is_active is not None:
        if user.is_active and not data.is_active:
            _revoke_user_sessions(db, user=user)
        user.is_active = data.is_active

    if data.role is not None and data.role != user.role:
        user.role = data.role
        user.token_version += 1

    record_audit_event(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        event_type="user_updated",
        status="success",
        details=f"target_user_id={user.id}, is_active={user.is_active}, role={user.role}",
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user


@router.post("/{user_id}/revoke", response_model=UserResponse)
def revoke_user_access(
    user_id: int,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Immediately deactivate a tenant user and revoke all active JWT/refresh sessions."""
    user = _get_tenant_user_or_404(db, user_id=user_id, tenant_id=current_user.tenant_id)
    if user.role == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot revoke another admin",
        )

    user.is_active = False
    _revoke_user_sessions(db, user=user)

    record_audit_event(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        event_type="access_revoked",
        status="success",
        details=f"revoked user_id={user.id}",
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Delete a non-admin user belonging to the admin's tenant."""
    user = _get_tenant_user_or_404(db, user_id=user_id, tenant_id=current_user.tenant_id)
    if user.role == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot delete another admin",
        )

    db.delete(user)
    record_audit_event(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        event_type="user_deleted",
        status="success",
        details=f"deleted user_id={user_id}",
        commit=False,
    )
    db.commit()
    return None
