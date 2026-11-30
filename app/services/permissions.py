"""Document-level RBAC permission management and access revocation service."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import String, and_, any_, cast, exists, not_, or_, select
from sqlalchemy.orm import Session

from app.core.rbac import AccessLevel, default_allowed_roles, get_role_level
from app.models.document import Chunk, Document, DocumentPermission
from app.models.user import User
from app.services.audit import record_audit_event


def _dialect_name(db: Session) -> str:
    bind = db.get_bind()
    return bind.dialect.name if bind is not None else "sqlite"


def role_membership_clause(model_cls, role: str, dialect_name: str):
    """Build a dialect-safe SQL predicate checking whether `role` is in `allowed_roles`."""
    if dialect_name == "postgresql":
        return any_(model_cls.allowed_roles) == role
    return cast(model_cls.allowed_roles, String).contains(f'"{role}"')


def document_authorization_clause(
    *,
    model_cls,
    doc_id_col,
    tenant_id: int,
    user_id: int,
    role: str,
    dialect_name: str,
):
    """Build the SQL authorization filter enforcing tenant isolation, RBAC, and overrides."""
    has_allow = exists(
        select(DocumentPermission.id).where(
            DocumentPermission.document_id == doc_id_col,
            DocumentPermission.tenant_id == tenant_id,
            DocumentPermission.user_id == user_id,
            DocumentPermission.effect == "allow",
            DocumentPermission.revoked_at.is_(None),
        )
    )
    has_deny = exists(
        select(DocumentPermission.id).where(
            DocumentPermission.document_id == doc_id_col,
            DocumentPermission.tenant_id == tenant_id,
            DocumentPermission.user_id == user_id,
            DocumentPermission.effect == "deny",
            DocumentPermission.revoked_at.is_(None),
        )
    )
    role_allowed = role_membership_clause(model_cls, role, dialect_name)
    return and_(
        model_cls.tenant_id == tenant_id,
        or_(
            has_allow,
            and_(role_allowed, not_(has_deny)),
        ),
    )


def get_tenant_document_or_404(db: Session, *, document_id: int, tenant_id: int) -> Document:
    """Fetch a document strictly scoped to `tenant_id` or raise 404."""
    doc = db.scalar(
        select(Document).where(
            Document.id == document_id,
            Document.tenant_id == tenant_id,
        )
    )
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )
    return doc


def get_authorized_document_or_403(
    db: Session,
    *,
    document_id: int,
    current_user: User,
) -> Document:
    """Verify tenant ownership and document-level access for `current_user`."""
    doc = db.scalar(
        select(Document).where(
            Document.id == document_id,
            Document.tenant_id == current_user.tenant_id,
        )
    )
    if doc is None:
        record_audit_event(
            db,
            tenant_id=current_user.tenant_id,
            user_id=current_user.id,
            role=current_user.role,
            event_type="unauthorized_access_attempt",
            status="denied_cross_tenant_or_missing",
            document_id=None,
            details=f"Attempted access to document_id={document_id}",
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )

    authorized = db.scalar(
        select(Document).where(
            Document.id == document_id,
            document_authorization_clause(
                model_cls=Document,
                doc_id_col=Document.id,
                tenant_id=current_user.tenant_id,
                user_id=current_user.id,
                role=current_user.role,
                dialect_name=_dialect_name(db),
            ),
        )
    )
    if authorized is None:
        record_audit_event(
            db,
            tenant_id=current_user.tenant_id,
            user_id=current_user.id,
            role=current_user.role,
            event_type="unauthorized_access_attempt",
            status="denied_insufficient_permissions",
            document_id=doc.id,
            details=f"role={current_user.role} denied access to document access_level={doc.access_level}",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access this document",
        )

    return authorized


def list_authorized_documents(db: Session, *, current_user: User) -> list[Document]:
    """List all documents in the user's tenant that the user is authorized to read."""
    query = (
        select(Document)
        .where(
            document_authorization_clause(
                model_cls=Document,
                doc_id_col=Document.id,
                tenant_id=current_user.tenant_id,
                user_id=current_user.id,
                role=current_user.role,
                dialect_name=_dialect_name(db),
            )
        )
        .order_by(Document.id.asc())
    )
    return list(db.scalars(query).all())


def update_document_permissions(
    db: Session,
    *,
    document_id: int,
    actor: User,
    access_level: int,
    allowed_roles: list[str] | None = None,
) -> Document:
    """Update a document's RBAC access_level and allowed_roles across document and chunks."""
    doc = get_tenant_document_or_404(db, document_id=document_id, tenant_id=actor.tenant_id)
    level = AccessLevel(access_level)
    resolved_roles = allowed_roles if allowed_roles is not None else default_allowed_roles(level)

    doc.access_level = int(level)
    doc.allowed_roles = resolved_roles

    chunks = db.scalars(
        select(Chunk).where(
            Chunk.document_id == doc.id,
            Chunk.tenant_id == actor.tenant_id,
        )
    ).all()
    for chunk in chunks:
        chunk.access_level = int(level)
        chunk.allowed_roles = resolved_roles

    record_audit_event(
        db,
        tenant_id=actor.tenant_id,
        user_id=actor.id,
        role=actor.role,
        event_type="permission_updated",
        status="success",
        document_id=doc.id,
        details=f"access_level={int(level)}, allowed_roles={resolved_roles}",
        commit=False,
    )
    db.commit()
    db.refresh(doc)
    return doc


def _get_target_tenant_user_or_404(db: Session, *, target_user_id: int, actor: User) -> User:
    target = db.scalar(
        select(User).where(
            User.id == target_user_id,
            User.tenant_id == actor.tenant_id,
        )
    )
    if target is None:
        record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            user_id=actor.id,
            role=actor.role,
            event_type="unauthorized_access_attempt",
            status="denied_cross_tenant_user_target",
            details=f"Attempted permission change for target_user_id={target_user_id}",
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found in tenant",
        )
    return target


def grant_user_document_access(
    db: Session,
    *,
    document_id: int,
    target_user_id: int,
    actor: User,
) -> DocumentPermission:
    """Grant explicit document access to a user within the same tenant."""
    doc = get_tenant_document_or_404(db, document_id=document_id, tenant_id=actor.tenant_id)
    target = _get_target_tenant_user_or_404(db, target_user_id=target_user_id, actor=actor)

    permission = db.scalar(
        select(DocumentPermission).where(
            DocumentPermission.document_id == doc.id,
            DocumentPermission.user_id == target.id,
            DocumentPermission.tenant_id == actor.tenant_id,
        )
    )
    if permission is None:
        permission = DocumentPermission(
            tenant_id=actor.tenant_id,
            document_id=doc.id,
            user_id=target.id,
            effect="allow",
            granted_by=actor.id,
            revoked_at=None,
        )
        db.add(permission)
    else:
        permission.effect = "allow"
        permission.granted_by = actor.id
        permission.revoked_at = None

    record_audit_event(
        db,
        tenant_id=actor.tenant_id,
        user_id=actor.id,
        role=actor.role,
        event_type="permission_granted",
        status="success",
        document_id=doc.id,
        details=f"target_user_id={target.id}, target_role={target.role}",
        commit=False,
    )
    db.commit()
    db.refresh(permission)
    return permission


def revoke_user_document_access(
    db: Session,
    *,
    document_id: int,
    target_user_id: int,
    actor: User,
) -> DocumentPermission:
    """Revoke a user's access to a specific document immediately and log the revocation."""
    doc = get_tenant_document_or_404(db, document_id=document_id, tenant_id=actor.tenant_id)
    target = _get_target_tenant_user_or_404(db, target_user_id=target_user_id, actor=actor)

    if get_role_level(target.role) >= get_role_level(actor.role) and target.id != actor.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot revoke permissions of a peer admin",
        )

    permission = db.scalar(
        select(DocumentPermission).where(
            DocumentPermission.document_id == doc.id,
            DocumentPermission.user_id == target.id,
            DocumentPermission.tenant_id == actor.tenant_id,
        )
    )
    now = datetime.now(timezone.utc)
    if permission is None:
        permission = DocumentPermission(
            tenant_id=actor.tenant_id,
            document_id=doc.id,
            user_id=target.id,
            effect="deny",
            granted_by=actor.id,
            revoked_at=None,
        )
        db.add(permission)
    else:
        permission.effect = "deny"
        permission.granted_by = actor.id
        permission.revoked_at = None

    record_audit_event(
        db,
        tenant_id=actor.tenant_id,
        user_id=actor.id,
        role=actor.role,
        event_type="permission_revoked",
        status="success",
        document_id=doc.id,
        details=f"revoked target_user_id={target.id} at {now.isoformat()}",
        commit=False,
    )
    db.commit()
    db.refresh(permission)
    return permission
