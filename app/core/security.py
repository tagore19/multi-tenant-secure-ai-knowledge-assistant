"""Authentication, JWT token creation/validation, and Argon2 password hashing."""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.rbac import VALID_ROLES
from app.models.user import RefreshToken

password_hasher = PasswordHash.recommended()

JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def get_jwt_secret() -> str:
    """Resolve JWT signing secret from environment or Settings."""
    secret = os.getenv("JWT_SECRET_KEY") or get_settings().jwt_secret_key
    if not secret:
        raise RuntimeError("JWT_SECRET_KEY is not configured")
    return secret


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2 hash."""
    return password_hasher.verify(plain_password, hashed_password)


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2."""
    return password_hasher.hash(plain_password)


def create_refresh_token() -> str:
    """Generate a cryptographically random opaque refresh token."""
    return secrets.token_urlsafe(64)


def hash_refresh_token(token: str) -> str:
    """Hash a refresh token using SHA-256 before database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_refresh_token_expiry() -> datetime:
    """Return UTC expiration timestamp for a newly issued refresh token."""
    return datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)


def save_refresh_token(db: Session, user_id: int) -> str:
    """Persist a hashed refresh token for a user and return the raw token."""
    token = create_refresh_token()
    db_token = RefreshToken(
        user_id=user_id,
        token_hash=hash_refresh_token(token),
        expires_at=get_refresh_token_expiry(),
    )
    db.add(db_token)
    db.commit()
    return token


def create_access_token(
    *,
    user_id: int,
    tenant_id: int,
    role: str,
    token_version: int,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed JWT carrying tenant, role, and revocation version claims."""
    now = datetime.now(timezone.utc)
    lifetime = expires_delta or timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "tenant_id": tenant_id,
        "role": role,
        "token_version": token_version,
        "iat": now,
        "exp": now + lifetime,
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    """Decode and verify a signed JWT access token."""
    return jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])


def get_current_user_claims(token: str = Depends(oauth2_scheme)) -> dict:
    """Validate bearer JWT claims and reject malformed, missing-claim, or invalid-role tokens."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")
        tenant_id = payload.get("tenant_id")
        role = payload.get("role")
        token_version = payload.get("token_version")

        if (
            not isinstance(user_id, str)
            or not user_id.isdigit()
            or not isinstance(tenant_id, int)
            or isinstance(tenant_id, bool)
            or tenant_id <= 0
            or not isinstance(role, str)
            or role not in VALID_ROLES
            or not isinstance(token_version, int)
            or isinstance(token_version, bool)
            or token_version < 0
        ):
            raise unauthorized

        return {
            "user_id": int(user_id),
            "tenant_id": tenant_id,
            "role": role,
            "token_version": token_version,
        }
    except (jwt.InvalidTokenError, TypeError, ValueError, RuntimeError):
        raise unauthorized
