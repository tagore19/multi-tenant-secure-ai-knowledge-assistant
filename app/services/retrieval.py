"""Permission-aware semantic vector retrieval enforcing tenant isolation and RBAC."""

from __future__ import annotations

import math
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Chunk, Document
from app.services.permissions import document_authorization_clause


@dataclass(frozen=True)
class RetrievedChunk:
    """Authorized document chunk returned with its parent title and similarity score."""

    chunk: Chunk
    document_title: str
    score: float


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def search_authorized_chunks(
    db: Session,
    *,
    query_embedding: list[float],
    tenant_id: int,
    user_id: int,
    role: str,
    limit: int = 5,
) -> list[RetrievedChunk]:
    """Retrieve top-k semantically similar chunks strictly authorized for the user.

    Authorization (tenant isolation, 3-level RBAC, and per-user document overrides)
    is enforced in SQL during retrieval before any content reaches the LLM.
    """
    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else "sqlite"

    auth_filter = document_authorization_clause(
        model_cls=Chunk,
        doc_id_col=Chunk.document_id,
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
        dialect_name=dialect_name,
    )

    if dialect_name == "postgresql":
        distance_expr = Chunk.embedding.cosine_distance(query_embedding)
        stmt = (
            select(Chunk, Document.title, (1.0 - distance_expr).label("score"))
            .join(Document, Document.id == Chunk.document_id)
            .where(auth_filter, Chunk.embedding.is_not(None))
            .order_by(distance_expr)
            .limit(limit)
        )
        rows = db.execute(stmt).all()
        return [
            RetrievedChunk(chunk=chunk, document_title=title, score=round(float(score or 0.0), 4))
            for chunk, title, score in rows
        ]

    # Non-PostgreSQL fallback (e.g., SQLite in hermetic tests):
    # Authorization filter is still strictly enforced in SQL before similarity ranking.
    stmt = (
        select(Chunk, Document.title)
        .join(Document, Document.id == Chunk.document_id)
        .where(auth_filter, Chunk.embedding.is_not(None))
    )
    authorized_rows = db.execute(stmt).all()
    scored = [
        RetrievedChunk(
            chunk=chunk,
            document_title=title,
            score=round(_cosine_similarity(query_embedding, chunk.embedding or []), 4),
        )
        for chunk, title in authorized_rows
    ]
    scored.sort(key=lambda item: item.score, reverse=True)
    return scored[:limit]
