"""Authentication endpoints: login, refresh token rotation, logout, password change."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.deps import get_authenticated_user
from app.core.rate_limit import limiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    get_refresh_token_expiry,
    hash_password,
    hash_refresh_token,
    save_refresh_token,
    verify_password,
)
from app.database import get_db
from app.models.user import RefreshToken, User
from app.schemas.auth import PasswordChange, RefreshRequest, TokenResponse
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    """Authenticate user credentials and issue a signed JWT plus rotating refresh token."""
    user = db.scalar(select(User).where(User.email == form_data.username))

    if (
        user is None
        or not user.is_active
        or not user.password_hash
        or not verify_password(form_data.password, user.password_hash)
    ):
        if user is not None:
            record_audit_event(
                db,
                tenant_id=user.tenant_id,
                user_id=user.id,
                role=user.role,
                event_type="auth_login_failed",
                status="denied",
                details="Invalid password or inactive account",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(
        user_id=user.id,
        tenant_id=user.tenant_id,
        role=user.role,
        token_version=user.token_version,
    )
    refresh_token = save_refresh_token(db, user.id)

    record_audit_event(
        db,
        tenant_id=user.tenant_id,
        user_id=user.id,
        role=user.role,
        event_type="auth_login_success",
        status="success",
    )

    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=TokenResponse)
def refresh_access_token(
    payload: RefreshRequest,
    db: Session = Depends(get_db),
):
    """Rotate a valid refresh token and detect token reuse attacks."""
    token_hash = hash_refresh_token(payload.refresh_token)
    db_token = db.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_hash)
        .with_for_update()
    )

    now = datetime.now(timezone.utc)
    if db_token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    if db_token.revoked_at is not None:
        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.user_id == db_token.user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected. All sessions revoked.",
        )

    expires_at = db_token.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    user = db.get(User, db_token.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User authentication is no longer valid",
        )

    db_token.revoked_at = now
    new_refresh_token = create_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_refresh_token(new_refresh_token),
            expires_at=get_refresh_token_expiry(),
        )
    )

    new_access_token = create_access_token(
        user_id=user.id,
        tenant_id=user.tenant_id,
        role=user.role,
        token_version=user.token_version,
    )

    db.commit()
    return TokenResponse(access_token=new_access_token, refresh_token=new_refresh_token)


@router.post("/logout")
def logout(
    payload: RefreshRequest,
    db: Session = Depends(get_db),
):
    """Revoke a refresh token on user logout."""
    token_hash = hash_refresh_token(payload.refresh_token)
    db_token = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if db_token is not None and db_token.revoked_at is None:
        db_token.revoked_at = datetime.now(timezone.utc)
        db.commit()
    return {"message": "Logged out successfully"}


@router.post("/change-password")
def change_password(
    data: PasswordChange,
    current_user: User = Depends(get_authenticated_user),
    db: Session = Depends(get_db),
):
    """Update password, increment token_version, and revoke active refresh tokens."""
    if not current_user.password_hash or not verify_password(data.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    if data.current_password == data.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different",
        )

    current_user.password_hash = hash_password(data.new_password)
    current_user.token_version += 1

    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == current_user.id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(timezone.utc))
    )
    record_audit_event(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        event_type="auth_password_changed",
        status="success",
        details="All active sessions revoked",
        commit=False,
    )
    db.commit()

    return {"message": "Password changed successfully. Please log in again."}
