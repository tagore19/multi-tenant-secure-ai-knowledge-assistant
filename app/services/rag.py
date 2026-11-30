"""End-to-end Retrieval-Augmented Generation (RAG) orchestration service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.core.rbac import get_role_level
from app.core.rls import apply_rls_context
from app.schemas.rag import AskResponse, SourceCitation
from app.services.audit import record_audit_event
from app.services.embeddings import create_embedding
from app.services.llm import generate_answer
from app.services.retrieval import search_authorized_chunks

NO_AUTHORIZED_CONTEXT_MESSAGE = "I don't have enough authorized information to answer."


def ask_question(
    db: Session,
    *,
    question: str,
    tenant_id: int,
    user_id: int,
    role: str,
    top_k: int = 5,
) -> AskResponse:
    """Execute tenant-isolated, RBAC-enforced semantic retrieval, audit logging, and QA."""
    apply_rls_context(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
        role_level=int(get_role_level(role)),
    )

    query_embedding = create_embedding(question)
    results = search_authorized_chunks(
        db,
        query_embedding=query_embedding,
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
        limit=top_k,
    )

    audit_status = "success" if results else "no_authorized_chunks"
    doc_ids = sorted({item.chunk.document_id for item in results})
    record_audit_event(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
        event_type="rag_query",
        status=audit_status,
        document_id=doc_ids[0] if len(doc_ids) == 1 else None,
        chunks_retrieved=len(results),
        details=f"document_ids={doc_ids}, top_k={top_k}",
    )

    if not results:
        return AskResponse(
            answer=NO_AUTHORIZED_CONTEXT_MESSAGE,
            sources=[],
            chunks_retrieved=0,
        )

    context_blocks = [
        f"[{item.document_title} | level={item.chunk.access_level}] {item.chunk.content}"
        for item in results
    ]
    answer = generate_answer(question, context_blocks)
    sources = [
        SourceCitation(
            document_id=item.chunk.document_id,
            document_title=item.document_title,
            chunk_id=item.chunk.id,
            chunk_index=item.chunk.chunk_index,
            access_level=item.chunk.access_level,
            score=item.score,
        )
        for item in results
    ]

    return AskResponse(
        answer=answer,
        sources=sources,
        chunks_retrieved=len(results),
    )
