"""Tenant-scoped security audit log endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import get_admin_user, get_rls_db
from app.models.audit import AuditLog
from app.models.user import User
from app.schemas.audit import AuditLogResponse

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get("", response_model=list[AuditLogResponse])
def list_audit_logs(
    event_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Retrieve security and RAG audit logs strictly scoped to the admin's tenant."""
    stmt = select(AuditLog).where(AuditLog.tenant_id == current_user.tenant_id)
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type)
    stmt = stmt.order_by(AuditLog.id.desc()).limit(limit)
    return list(db.scalars(stmt).all())
