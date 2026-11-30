"""Audit log response schema."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: int
    user_id: int | None
    role: str
    event_type: str
    status: str
    document_id: int | None
    chunks_retrieved: int
    details: str
    created_at: datetime
