"""FastAPI entrypoint for Multi-Tenant Secure AI Knowledge Assistant."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text

from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.documents import router as documents_router
from app.api.rag import router as rag_router
from app.api.users import router as users_router
from app.config import get_settings
from app.core.rate_limit import limiter
from app.database import create_tables, engine


@asynccontextmanager
async def lifespan(_: FastAPI):
    create_tables()
    yield


settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Multi-Tenant Secure AI Knowledge Assistant with 3-level RBAC, "
        "PostgreSQL Row-Level Security (RLS), pgvector semantic retrieval, "
        "document permission management, access revocation, and audit logging."
    ),
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(documents_router)
app.include_router(rag_router)
app.include_router(audit_router)


@app.get("/health", tags=["Health"])
def health_check():
    """Liveness check returning service identity."""
    return {"status": "ok", "service": settings.app_name}


@app.get("/health/database", tags=["Health"])
def database_health_check():
    """Readiness check verifying database connectivity."""
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return {"database": "ok"}
