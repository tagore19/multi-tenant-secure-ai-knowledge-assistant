# Multi-Tenant Secure AI Knowledge Assistant

**Python | FastAPI | PostgreSQL | pgvector | JWT | RBAC | Row-Level Security (RLS)**

A production-structured, multi-tenant Retrieval-Augmented Generation (RAG) knowledge assistant built with **FastAPI**, **PostgreSQL**, **pgvector**, **JWT authentication**, **3-level Role-Based Access Control (RBAC)**, and **PostgreSQL Row-Level Security (RLS)**.

The core security principle is defense-in-depth: **tenant isolation, RBAC clearance, and document-level access control are enforced inside the database retrieval layer—before any document chunk reaches the LLM.**

---

## Key Capabilities & Verified Metrics

- **Multi-Tenant RAG Pipeline:** Supports **3 tenant organizations** (*Acme FinTech Corp*, *NovaHealth Systems*, *Vertex Cloud Platforms*) and **108 indexed enterprise documents** (`data/seed_corpus.json`) with automated chunking, 384-dimensional vector embeddings, semantic retrieval, and LLM-powered question answering.
- **3-Level Hierarchical RBAC:**
  - **Level 1 (`employee`):** General internal handbooks, onboarding, and SOPs.
  - **Level 2 (`manager`):** Departmental financials, SLAs, operations, and compliance reviews (inherits Level 1).
  - **Level 3 (`admin`):** Restricted board briefings, M&A memos, security audits, user administration, and permission management (inherits Levels 1–2).
- **PostgreSQL Row-Level Security (RLS):** Enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` policies across `documents`, `chunks`, `document_permissions`, and `audit_logs` using transaction-scoped PostgreSQL `set_config` session variables (`app.current_tenant_id`, `app.current_user_id`, `app.current_user_role`, `app.current_role_level`).
- **Document Permission Management & Access Revocation:**
  - Update document sensitivity levels and allowed roles (`PUT /documents/{id}/permissions`).
  - Grant or revoke per-user document access overrides (`POST /documents/{id}/permissions/grant`, `POST /documents/{id}/permissions/revoke`).
  - Immediate user session revocation (`POST /users/{id}/revoke`, `PATCH /users/{id}`, `/auth/change-password`) using JWT `token_version` invalidation and rotating refresh tokens with reuse detection.
- **Immutable Audit Logging:** Records RAG query outcomes, document ingestion, permission changes, access revocations, failed logins, and unauthorized/cross-tenant access attempts (`GET /audit-logs`).
- **Automated Security Verification:** Validated through a comprehensive automated security test suite covering cross-tenant data leakage, unauthorized access, RBAC boundaries, JWT tampering, token rotation/revocation, and RLS enforcement.

---

## Tech Stack

| Layer | Technology |
|---|---|
| API Framework | FastAPI, Pydantic v2, SlowAPI |
| Server | Uvicorn |
| Database & Vector Search | PostgreSQL 16 + `pgvector` (384-dim cosine similarity) |
| ORM & Migrations | SQLAlchemy 2.x, Alembic |
| Security & Auth | PyJWT (`HS256`), Argon2 (`pwdlib`), PostgreSQL RLS, 3-level RBAC |
| Embeddings & LLM | Sentence Transformers (`all-MiniLM-L6-v2`), Groq API |
| Testing | Pytest + FastAPI `TestClient` |

---

## Project Structure

```text
Multi-Tenant Secure AI Knowledge Assistant/
├── alembic/
│   ├── env.py
│   └── versions/
│       └── 001_initial_schema_and_rls.py
├── app/
│   ├── api/                    # FastAPI route handlers (auth, users, documents, rag, audit)
│   ├── core/                   # Security/JWT, 3-level RBAC, PostgreSQL RLS, dependencies, rate limit
│   ├── models/                 # SQLAlchemy ORM models (Tenant, User, Document, Chunk, AuditLog)
│   ├── schemas/                # Pydantic request & response schemas
│   ├── services/               # Ingestion, chunking, embeddings, retrieval, permissions, audit, LLM, RAG
│   ├── config.py               # Environment-driven configuration
│   ├── database.py             # SQLAlchemy engine & session lifecycle
│   └── main.py                 # FastAPI application entrypoint
├── data/
│   └── seed_corpus.json        # 3-tenant, 108-document enterprise dataset
├── scripts/
│   ├── seed_database.py        # Loads 3 tenants, 9 RBAC users, and 108 indexed documents
│   └── verify_metrics.py       # Reports corpus and database metrics
├── tests/
│   ├── conftest.py
│   ├── test_auth_and_jwt.py
│   ├── test_rbac_and_users.py
│   ├── test_ingestion_and_rag.py
│   ├── test_permissions_and_revocation.py
│   └── test_security_isolation.py
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Local Setup

### 1. Create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 2. Configure environment variables

Copy `.env.example` to `.env` and set your database URL, `JWT_SECRET_KEY`, and `GROQ_API_KEY`:

```powershell
Copy-Item .env.example .env
```

### 3. Start PostgreSQL + pgvector

```powershell
docker compose up -d postgres
```

### 4. Apply database migrations & PostgreSQL RLS policies

```powershell
alembic upgrade head
```

### 5. Seed the 3-tenant, 108-document corpus

```powershell
python -m scripts.seed_database
python -m scripts.verify_metrics
```

### 6. Start the API server

```powershell
uvicorn app.main:app --reload
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs`.

---

## API Overview

| Endpoint | Access | Purpose |
|---|---|---|
| `POST /auth/login` | Public (rate-limited) | Issue JWT + rotating refresh token |
| `POST /auth/refresh` | Public | Rotate refresh token with reuse detection |
| `POST /auth/logout` | Public | Revoke refresh token |
| `POST /auth/change-password` | Authenticated | Rotate password & invalidate active JWTs |
| `GET/POST/PATCH/DELETE /users` | Level 3 (`admin`) | Tenant-scoped user lifecycle management |
| `POST /users/{id}/revoke` | Level 3 (`admin`) | Immediately revoke user sessions & deactivate account |
| `POST /documents` | Level 2+ (`manager`/`admin`) | Ingest, chunk, embed, and index documents |
| `GET /documents`, `GET /documents/{id}` | Authenticated | List or read RBAC-authorized tenant documents |
| `GET/PUT /documents/{id}/permissions` | Level 3 (`admin`) | Inspect or update document access levels & roles |
| `POST /documents/{id}/permissions/grant` | Level 3 (`admin`) | Grant explicit per-user document access |
| `POST /documents/{id}/permissions/revoke` | Level 3 (`admin`) | Revoke per-user document access immediately |
| `POST /rag/ask` | Authenticated | Permission-aware semantic retrieval & grounded QA |
| `GET /audit-logs` | Level 3 (`admin`) | Inspect tenant-scoped security & query audit trail |

---

## Running the Automated Security Test Suite

```powershell
python -m pytest -v
```
