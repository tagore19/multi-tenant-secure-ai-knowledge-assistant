"""Immutable security and RAG audit logging service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.audit import AuditLog


def record_audit_event(
    db: Session,
    *,
    tenant_id: int,
    user_id: int | None,
    role: str,
    event_type: str,
    status: str,
    document_id: int | None = None,
    chunks_retrieved: int = 0,
    details: str = "",
    commit: bool = True,
) -> AuditLog:
    """Persist a tenant-scoped audit log entry."""
    entry = AuditLog(
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
        event_type=event_type,
        status=status,
        document_id=document_id,
        chunks_retrieved=chunks_retrieved,
        details=details,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry
