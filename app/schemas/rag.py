"""RAG query and grounded response schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=15)


class SourceCitation(BaseModel):
    document_id: int
    document_title: str
    chunk_id: int
    chunk_index: int
    access_level: int
    score: float


class AskResponse(BaseModel):
    answer: str
    sources: list[SourceCitation] = Field(default_factory=list)
    chunks_retrieved: int = 0
