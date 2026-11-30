"""Document ingestion, retrieval, and permission management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.deps import (
    get_admin_user,
    get_authenticated_user,
    get_manager_or_admin_user,
    get_rls_db,
)
from app.core.rbac import get_role_level
from app.models.document import Chunk, Document, DocumentPermission
from app.models.user import User
from app.schemas.document import (
    DocumentDetailResponse,
    DocumentIngestRequest,
    DocumentPermissionEntryResponse,
    DocumentPermissionsResponse,
    DocumentPermissionUpdate,
    DocumentResponse,
    UserDocumentPermissionRequest,
)
from app.services.audit import record_audit_event
from app.services.ingestion import ingest_document
from app.services.permissions import (
    get_authorized_document_or_403,
    get_tenant_document_or_404,
    grant_user_document_access,
    list_authorized_documents,
    revoke_user_document_access,
    update_document_permissions,
)

router = APIRouter(prefix="/documents", tags=["Documents & Permissions"])


def _chunk_counts_by_document(db: Session, tenant_id: int) -> dict[int, int]:
    rows = db.execute(
        select(Chunk.document_id, func.count(Chunk.id))
        .where(Chunk.tenant_id == tenant_id)
        .group_by(Chunk.document_id)
    ).all()
    return {doc_id: count for doc_id, count in rows}


@router.post("", response_model=DocumentResponse, status_code=status.HTTP_201_CREATED)
def create_document(
    payload: DocumentIngestRequest,
    current_user: User = Depends(get_manager_or_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Ingest, chunk, and embed a new document in the authenticated user's tenant."""
    if payload.access_level > int(get_role_level(current_user.role)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot ingest a document with a higher access_level than your own role",
        )

    doc, chunks = ingest_document(
        db,
        tenant_id=current_user.tenant_id,
        title=payload.title,
        category=payload.category,
        content=payload.content,
        access_level=payload.access_level,
        allowed_roles=payload.allowed_roles,
        created_by=current_user.id,
        actor_role=current_user.role,
    )
    return DocumentResponse(
        id=doc.id,
        tenant_id=doc.tenant_id,
        title=doc.title,
        category=doc.category,
        access_level=doc.access_level,
        allowed_roles=doc.allowed_roles,
        chunk_count=len(chunks),
        created_at=doc.created_at,
    )


@router.get("", response_model=list[DocumentResponse])
def list_documents(
    current_user: User = Depends(get_authenticated_user),
    db: Session = Depends(get_rls_db),
):
    """List documents in the user's tenant that pass 3-level RBAC and user permissions."""
    docs = list_authorized_documents(db, current_user=current_user)
    counts = _chunk_counts_by_document(db, current_user.tenant_id)
    return [
        DocumentResponse(
            id=doc.id,
            tenant_id=doc.tenant_id,
            title=doc.title,
            category=doc.category,
            access_level=doc.access_level,
            allowed_roles=doc.allowed_roles,
            chunk_count=counts.get(doc.id, 0),
            created_at=doc.created_at,
        )
        for doc in docs
    ]


@router.get("/{document_id}", response_model=DocumentDetailResponse)
def get_document(
    document_id: int,
    current_user: User = Depends(get_authenticated_user),
    db: Session = Depends(get_rls_db),
):
    """Fetch document details if tenant ownership and document-level access succeed."""
    doc = get_authorized_document_or_403(
        db,
        document_id=document_id,
        current_user=current_user,
    )
    chunk_count = db.scalar(
        select(func.count(Chunk.id)).where(
            Chunk.document_id == doc.id,
            Chunk.tenant_id == current_user.tenant_id,
        )
    ) or 0
    return DocumentDetailResponse(
        id=doc.id,
        tenant_id=doc.tenant_id,
        title=doc.title,
        category=doc.category,
        content=doc.content,
        access_level=doc.access_level,
        allowed_roles=doc.allowed_roles,
        chunk_count=chunk_count,
        created_at=doc.created_at,
    )


@router.delete("/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_document(
    document_id: int,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Delete a tenant document and its indexed chunks (admin only)."""
    doc = get_tenant_document_or_404(db, document_id=document_id, tenant_id=current_user.tenant_id)
    db.delete(doc)
    record_audit_event(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        event_type="document_deleted",
        status="success",
        details=f"deleted document_id={document_id}",
        commit=False,
    )
    db.commit()
    return None


@router.get("/{document_id}/permissions", response_model=DocumentPermissionsResponse)
def get_permissions(
    document_id: int,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Inspect RBAC access level, allowed roles, and explicit user overrides for a document."""
    doc = get_tenant_document_or_404(db, document_id=document_id, tenant_id=current_user.tenant_id)
    overrides = list(
        db.scalars(
            select(DocumentPermission)
            .where(
                DocumentPermission.document_id == doc.id,
                DocumentPermission.tenant_id == current_user.tenant_id,
            )
            .order_by(DocumentPermission.id.asc())
        ).all()
    )
    return DocumentPermissionsResponse(
        document_id=doc.id,
        tenant_id=doc.tenant_id,
        access_level=doc.access_level,
        allowed_roles=doc.allowed_roles,
        user_overrides=[DocumentPermissionEntryResponse.model_validate(item) for item in overrides],
    )


@router.put("/{document_id}/permissions", response_model=DocumentResponse)
def set_permissions(
    document_id: int,
    payload: DocumentPermissionUpdate,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Update document RBAC access level and allowed roles across document and chunks."""
    doc = update_document_permissions(
        db,
        document_id=document_id,
        actor=current_user,
        access_level=payload.access_level,
        allowed_roles=payload.allowed_roles,
    )
    chunk_count = db.scalar(
        select(func.count(Chunk.id)).where(
            Chunk.document_id == doc.id,
            Chunk.tenant_id == current_user.tenant_id,
        )
    ) or 0
    return DocumentResponse(
        id=doc.id,
        tenant_id=doc.tenant_id,
        title=doc.title,
        category=doc.category,
        access_level=doc.access_level,
        allowed_roles=doc.allowed_roles,
        chunk_count=chunk_count,
        created_at=doc.created_at,
    )


@router.post("/{document_id}/permissions/grant", response_model=DocumentPermissionEntryResponse)
def grant_permission(
    document_id: int,
    payload: UserDocumentPermissionRequest,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Grant a specific tenant user access to a document."""
    perm = grant_user_document_access(
        db,
        document_id=document_id,
        target_user_id=payload.user_id,
        actor=current_user,
    )
    return DocumentPermissionEntryResponse.model_validate(perm)


@router.post("/{document_id}/permissions/revoke", response_model=DocumentPermissionEntryResponse)
def revoke_permission(
    document_id: int,
    payload: UserDocumentPermissionRequest,
    current_user: User = Depends(get_admin_user),
    db: Session = Depends(get_rls_db),
):
    """Revoke a specific tenant user's access to a document immediately."""
    perm = revoke_user_document_access(
        db,
        document_id=document_id,
        target_user_id=payload.user_id,
        actor=current_user,
    )
    return DocumentPermissionEntryResponse.model_validate(perm)
