"""Document ingestion pipeline: validation, chunking, embedding, and persistence."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.rbac import AccessLevel, default_allowed_roles
from app.models.document import Chunk, Document
from app.services.audit import record_audit_event
from app.services.chunking import chunk_text
from app.services.embeddings import create_embeddings


def ingest_document(
    db: Session,
    *,
    tenant_id: int,
    title: str,
    content: str,
    category: str = "general",
    access_level: int = 1,
    allowed_roles: list[str] | None = None,
    created_by: int | None = None,
    actor_role: str = "admin",
    generate_embeddings: bool = True,
    commit: bool = True,
) -> tuple[Document, list[Chunk]]:
    """Ingest a document, split into chunks, index embeddings, and log the event."""
    settings = get_settings()
    level = AccessLevel(access_level)
    resolved_roles = allowed_roles if allowed_roles is not None else default_allowed_roles(level)

    document = Document(
        tenant_id=tenant_id,
        title=title,
        category=category,
        content=content,
        access_level=int(level),
        allowed_roles=resolved_roles,
        created_by=created_by,
    )
    db.add(document)
    db.flush()

    text_chunks = chunk_text(
        content,
        chunk_size=settings.chunk_size,
        overlap=settings.chunk_overlap,
    )
    embeddings = create_embeddings(text_chunks) if generate_embeddings else [None] * len(text_chunks)

    created_chunks: list[Chunk] = []
    for idx, (chunk_content, embedding) in enumerate(zip(text_chunks, embeddings)):
        chunk = Chunk(
            tenant_id=tenant_id,
            document_id=document.id,
            content=chunk_content,
            chunk_index=idx,
            access_level=int(level),
            allowed_roles=resolved_roles,
            embedding=embedding,
        )
        db.add(chunk)
        created_chunks.append(chunk)

    record_audit_event(
        db,
        tenant_id=tenant_id,
        user_id=created_by,
        role=actor_role,
        event_type="document_ingested",
        status="success",
        document_id=document.id,
        chunks_retrieved=len(created_chunks),
        details=f"title={title!r}, access_level={int(level)}, roles={resolved_roles}",
        commit=False,
    )

    if commit:
        db.commit()
        db.refresh(document)
    else:
        db.flush()

    return document, created_chunks
