"""Verify dataset scale, tenant distribution, RBAC levels, and embedding coverage."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from sqlalchemy import func, select

from app.core.rls import apply_rls_context
from app.database import SessionLocal
from app.models.document import Chunk, Document
from app.models.tenant import Tenant
from app.models.user import User


def summarize_corpus_file(corpus_path: Path) -> dict:
    """Inspect the committed seed corpus JSON file and compute exact metrics."""
    data = json.loads(corpus_path.read_text(encoding="utf-8"))
    tenants = data["tenants"]
    level_counts: Counter[int] = Counter()
    total_docs = 0
    total_users = 0

    per_tenant = []
    for tenant in tenants:
        docs = tenant["documents"]
        users = tenant["users"]
        total_docs += len(docs)
        total_users += len(users)
        for doc in docs:
            level_counts[doc["access_level"]] += 1
        per_tenant.append(
            {
                "name": tenant["name"],
                "slug": tenant["slug"],
                "users": len(users),
                "documents": len(docs),
            }
        )

    return {
        "tenant_count": len(tenants),
        "user_count": total_users,
        "document_count": total_docs,
        "access_level_distribution": dict(sorted(level_counts.items())),
        "tenants": per_tenant,
    }


def summarize_database() -> dict:
    """Query the configured database for live tenant, user, document, and chunk counts."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.config import get_settings

    settings = get_settings()
    connect_args = {"connect_timeout": 2} if settings.database_url.startswith("postgresql") else {}
    quick_engine = create_engine(settings.database_url, connect_args=connect_args)
    QuickSession = sessionmaker(bind=quick_engine)
    db = QuickSession()
    try:
        apply_rls_context(db, tenant_id=0, user_id=0, role="admin", role_level=3, bypass=True)
        return {
            "tenants": db.scalar(select(func.count(Tenant.id))) or 0,
            "users": db.scalar(select(func.count(User.id))) or 0,
            "documents": db.scalar(select(func.count(Document.id))) or 0,
            "chunks": db.scalar(select(func.count(Chunk.id))) or 0,
            "embedded_chunks": db.scalar(
                select(func.count(Chunk.id)).where(Chunk.embedding.is_not(None))
            ) or 0,
        }
    finally:
        db.close()
        quick_engine.dispose()


if __name__ == "__main__":
    corpus_path = Path(__file__).resolve().parent.parent / "data" / "seed_corpus.json"
    corpus_summary = summarize_corpus_file(corpus_path)
    print("Corpus Metrics:", json.dumps(corpus_summary, indent=2))
    try:
        db_summary = summarize_database()
        print("Database Metrics:", json.dumps(db_summary, indent=2))
    except Exception as exc:
        print(f"Database check skipped ({exc})")
