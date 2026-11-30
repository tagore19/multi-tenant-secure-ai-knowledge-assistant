"""Database seeder loading 3 tenant organizations, 3-level RBAC users, and 108 indexed documents."""

from __future__ import annotations

import json
import os
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rls import apply_rls_context, enable_rls_policies
from app.core.security import hash_password
from app.database import SessionLocal, create_tables
from app.models.document import Document
from app.models.tenant import Tenant
from app.models.user import User
from app.services.ingestion import ingest_document

DEFAULT_CORPUS_PATH = Path(__file__).resolve().parent.parent / "data" / "seed_corpus.json"


def _resolve_seed_password(env_var: str, fallback: str) -> str:
    value = os.getenv(env_var, "").strip()
    return value or fallback


def seed_from_corpus(
    db: Session,
    *,
    corpus_path: Path = DEFAULT_CORPUS_PATH,
    default_password: str | None = None,
) -> dict[str, int]:
    """Idempotently seed 3 tenants, 9 RBAC users, and 108 indexed documents."""
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))

    # Enable PostgreSQL RLS if running on Postgres, and bypass RLS during initial seed.
    enable_rls_policies(db)
    apply_rls_context(db, tenant_id=0, user_id=0, role="admin", role_level=3, bypass=True)

    tenants_created = 0
    users_created = 0
    documents_created = 0
    chunks_created = 0

    for tenant_spec in corpus["tenants"]:
        tenant = db.scalar(select(Tenant).where(Tenant.slug == tenant_spec["slug"]))
        if tenant is None:
            tenant = Tenant(name=tenant_spec["name"], slug=tenant_spec["slug"])
            db.add(tenant)
            db.flush()
            tenants_created += 1

        admin_user: User | None = None
        for user_spec in tenant_spec["users"]:
            user = db.scalar(select(User).where(User.email == user_spec["email"]))
            if user is None:
                raw_password = default_password or _resolve_seed_password(
                    user_spec["password_env"],
                    f"DemoPass!_{tenant_spec['slug']}_{user_spec['role']}1",
                )
                user = User(
                    tenant_id=tenant.id,
                    email=user_spec["email"],
                    full_name=user_spec["full_name"],
                    password_hash=hash_password(raw_password),
                    role=user_spec["role"],
                    is_active=True,
                )
                db.add(user)
                db.flush()
                users_created += 1
            if user.role == "admin":
                admin_user = user

        for doc_spec in tenant_spec["documents"]:
            existing_doc = db.scalar(
                select(Document).where(
                    Document.tenant_id == tenant.id,
                    Document.title == doc_spec["title"],
                )
            )
            if existing_doc is None:
                _, chunks = ingest_document(
                    db,
                    tenant_id=tenant.id,
                    title=doc_spec["title"],
                    category=doc_spec["category"],
                    content=doc_spec["content"],
                    access_level=doc_spec["access_level"],
                    allowed_roles=doc_spec.get("allowed_roles"),
                    created_by=admin_user.id if admin_user else None,
                    actor_role="admin",
                    generate_embeddings=True,
                    commit=False,
                )
                documents_created += 1
                chunks_created += len(chunks)

    db.commit()
    return {
        "tenants_created": tenants_created,
        "users_created": users_created,
        "documents_created": documents_created,
        "chunks_created": chunks_created,
    }


def main() -> None:
    create_tables()
    db = SessionLocal()
    try:
        summary = seed_from_corpus(db)
        print(
            "Seed completed:",
            f"tenants_created={summary['tenants_created']},",
            f"users_created={summary['users_created']},",
            f"documents_created={summary['documents_created']},",
            f"chunks_created={summary['chunks_created']}",
        )
    finally:
        db.close()


if __name__ == "__main__":
    main()
