"""Permission-aware RAG question-answering endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_authenticated_user, get_rls_db
from app.models.user import User
from app.schemas.rag import AskRequest, AskResponse
from app.services.rag import ask_question

router = APIRouter(prefix="/rag", tags=["RAG Assistant"])


@router.post("/ask", response_model=AskResponse)
def ask_rag(
    data: AskRequest,
    current_user: User = Depends(get_authenticated_user),
    db: Session = Depends(get_rls_db),
):
    """Answer a question using only tenant-isolated, RBAC-authorized chunks."""
    return ask_question(
        db,
        question=data.question,
        tenant_id=current_user.tenant_id,
        user_id=current_user.id,
        role=current_user.role,
        top_k=data.top_k,
    )
