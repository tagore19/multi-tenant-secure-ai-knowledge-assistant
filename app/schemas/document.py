"""Document ingestion and permission management schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.rbac import VALID_ROLES


class DocumentIngestRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)
    category: str = Field(default="general", min_length=1, max_length=100)
    content: str = Field(..., min_length=1)
    access_level: int = Field(default=1, ge=1, le=3)
    allowed_roles: list[str] | None = None

    @field_validator("allowed_roles")
    @classmethod
    def check_allowed_roles(cls, roles: list[str] | None) -> list[str] | None:
        if roles is None:
            return None
        normalized = [role.strip().lower() for role in roles if role.strip()]
        if not normalized:
            raise ValueError("allowed_roles cannot be empty when provided")
        invalid = [role for role in normalized if role not in VALID_ROLES]
        if invalid:
            raise ValueError(f"Unsupported roles in allowed_roles: {invalid}")
        return list(dict.fromkeys(normalized))


class DocumentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: int
    title: str
    category: str
    access_level: int
    allowed_roles: list[str]
    chunk_count: int = 0
    created_at: datetime


class DocumentDetailResponse(DocumentResponse):
    content: str


class DocumentPermissionUpdate(BaseModel):
    access_level: int = Field(..., ge=1, le=3)
    allowed_roles: list[str] | None = None

    @field_validator("allowed_roles")
    @classmethod
    def check_allowed_roles(cls, roles: list[str] | None) -> list[str] | None:
        return DocumentIngestRequest.check_allowed_roles(roles)


class UserDocumentPermissionRequest(BaseModel):
    user_id: int = Field(..., gt=0)


class DocumentPermissionEntryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    document_id: int
    user_id: int
    effect: str
    granted_by: int | None
    created_at: datetime
    revoked_at: datetime | None


class DocumentPermissionsResponse(BaseModel):
    document_id: int
    tenant_id: int
    access_level: int
    allowed_roles: list[str]
    user_overrides: list[DocumentPermissionEntryResponse]
