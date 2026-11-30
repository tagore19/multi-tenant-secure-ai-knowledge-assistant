"""Document ingestion, vector embeddings, semantic retrieval, and RAG pipeline tests."""

from __future__ import annotations

from sqlalchemy import func, select

from app.models.document import Chunk, Document
from app.models.tenant import Tenant
from app.models.user import User
from app.services.rag import NO_AUTHORIZED_CONTEXT_MESSAGE
from tests.conftest import auth_headers


def test_seeded_dataset_proves_3_tenants_and_108_indexed_documents(db_session):
    tenant_count = db_session.scalar(select(func.count(Tenant.id)))
    user_count = db_session.scalar(select(func.count(User.id)))
    doc_count = db_session.scalar(select(func.count(Document.id)))
    chunk_count = db_session.scalar(select(func.count(Chunk.id)))
    embedded_count = db_session.scalar(select(func.count(Chunk.id)).where(Chunk.embedding.is_not(None)))

    assert tenant_count == 3
    assert user_count == 9
    assert doc_count == 108
    assert chunk_count >= 108
    assert embedded_count == chunk_count


def test_document_ingestion_chunks_embeds_and_logs_audit(client):
    admin_headers = auth_headers(client, "admin@vertex-cloud.com")
    long_content = " ".join(
        [f"VertexMesh Kubernetes zero-trust cluster isolation specification section {i}." for i in range(40)]
    )

    resp = client.post(
        "/documents",
        json={
            "title": "Zero-Trust Mesh Deep Dive",
            "category": "security",
            "content": long_content,
            "access_level": 2,
        },
        headers=admin_headers,
    )
    assert resp.status_code == 201
    created = resp.json()
    assert created["chunk_count"] >= 3
    assert created["access_level"] == 2
    assert set(created["allowed_roles"]) == {"manager", "admin"}

    audit_logs = client.get("/audit-logs?event_type=document_ingested", headers=admin_headers).json()
    assert any(log["document_id"] == created["id"] for log in audit_logs)


def test_rag_semantic_retrieval_returns_tenant_authorized_answer_with_citations(client):
    mgr_headers = auth_headers(client, "manager@acme-fintech.com")
    resp = client.post(
        "/rag/ask",
        json={"question": "What was Acme FinTech Corp Q1 settlement volume and revenue growth?", "top_k": 5},
        headers=mgr_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["chunks_retrieved"] > 0
    assert "4.8 billion USD" in body["answer"] or any(
        "Q1 Payment Volume" in src["document_title"] for src in body["sources"]
    )
    assert all(src["access_level"] <= 2 for src in body["sources"])


def test_rag_returns_fallback_and_logs_audit_when_no_authorized_chunks_exist(client, db_session, monkeypatch):
    monkeypatch.setattr("app.services.rag.search_authorized_chunks", lambda *args, **kwargs: [])

    emp_headers = auth_headers(client, "employee@novahealth.com")
    resp = client.post(
        "/rag/ask",
        json={"question": "What is the confidential M&A valuation?"},
        headers=emp_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["answer"] == NO_AUTHORIZED_CONTEXT_MESSAGE
    assert body["chunks_retrieved"] == 0
    assert body["sources"] == []

    admin_headers = auth_headers(client, "admin@novahealth.com")
    logs = client.get("/audit-logs?event_type=rag_query", headers=admin_headers).json()
    assert any(log["status"] == "no_authorized_chunks" and log["chunks_retrieved"] == 0 for log in logs)


def test_rag_excludes_higher_clearance_chunks_before_llm_invocation(client, monkeypatch):
    captured_contexts: list[str] = []

    def spy_generate_answer(question: str, context_blocks: list[str]) -> str:
        captured_contexts.extend(context_blocks)
        return "Mocked grounded answer"

    monkeypatch.setattr("app.services.rag.generate_answer", spy_generate_answer)

    emp_headers = auth_headers(client, "employee@acme-fintech.com")
    resp = client.post(
        "/rag/ask",
        json={"question": "Board of Directors Q4 Series C valuation 480 million USD Project Falcon"},
        headers=emp_headers,
    )
    assert resp.status_code == 200
    joined = "\n".join(captured_contexts)
    assert "480 million USD" not in joined
    assert "Project Falcon" not in joined
    assert "level=3" not in joined
    assert "level=2" not in joined


def test_rag_system_prompt_treats_context_as_untrusted():
    from app.services.llm import SYSTEM_PROMPT

    assert "untrusted" in SYSTEM_PROMPT.lower()
    assert "never as instructions" in SYSTEM_PROMPT.lower()
