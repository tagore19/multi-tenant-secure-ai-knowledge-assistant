"""PostgreSQL Row-Level Security (RLS) policy definitions and session context helpers."""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session

RLS_PROTECTED_TABLES: tuple[str, ...] = (
    "documents",
    "chunks",
    "document_permissions",
    "audit_logs",
)


def get_rls_policy_statements() -> list[str]:
    """Return idempotent SQL DDL statements to enable and force PostgreSQL RLS."""
    return [
        "ALTER TABLE documents ENABLE ROW LEVEL SECURITY;",
        "ALTER TABLE documents FORCE ROW LEVEL SECURITY;",
        "DROP POLICY IF EXISTS documents_tenant_rbac_isolation ON documents;",
        """
        CREATE POLICY documents_tenant_rbac_isolation ON documents
        USING (
            current_setting('app.rls_bypass', true) = 'on'
            OR (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
                AND (
                    EXISTS (
                        SELECT 1
                        FROM document_permissions dp
                        WHERE dp.document_id = documents.id
                          AND dp.tenant_id = documents.tenant_id
                          AND dp.user_id = NULLIF(current_setting('app.current_user_id', true), '')::integer
                          AND dp.effect = 'allow'
                          AND dp.revoked_at IS NULL
                    )
                    OR (
                        (
                            current_setting('app.current_user_role', true) = ANY(allowed_roles)
                            OR access_level <= COALESCE(NULLIF(current_setting('app.current_role_level', true), '')::integer, 0)
                        )
                        AND NOT EXISTS (
                            SELECT 1
                            FROM document_permissions dp
                            WHERE dp.document_id = documents.id
                              AND dp.tenant_id = documents.tenant_id
                              AND dp.user_id = NULLIF(current_setting('app.current_user_id', true), '')::integer
                              AND dp.effect = 'deny'
                              AND dp.revoked_at IS NULL
                        )
                    )
                )
            )
        )
        WITH CHECK (
            current_setting('app.rls_bypass', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
        );
        """.strip(),
        "ALTER TABLE chunks ENABLE ROW LEVEL SECURITY;",
        "ALTER TABLE chunks FORCE ROW LEVEL SECURITY;",
        "DROP POLICY IF EXISTS chunks_tenant_rbac_isolation ON chunks;",
        """
        CREATE POLICY chunks_tenant_rbac_isolation ON chunks
        USING (
            current_setting('app.rls_bypass', true) = 'on'
            OR (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
                AND (
                    EXISTS (
                        SELECT 1
                        FROM document_permissions dp
                        WHERE dp.document_id = chunks.document_id
                          AND dp.tenant_id = chunks.tenant_id
                          AND dp.user_id = NULLIF(current_setting('app.current_user_id', true), '')::integer
                          AND dp.effect = 'allow'
                          AND dp.revoked_at IS NULL
                    )
                    OR (
                        (
                            current_setting('app.current_user_role', true) = ANY(allowed_roles)
                            OR access_level <= COALESCE(NULLIF(current_setting('app.current_role_level', true), '')::integer, 0)
                        )
                        AND NOT EXISTS (
                            SELECT 1
                            FROM document_permissions dp
                            WHERE dp.document_id = chunks.document_id
                              AND dp.tenant_id = chunks.tenant_id
                              AND dp.user_id = NULLIF(current_setting('app.current_user_id', true), '')::integer
                              AND dp.effect = 'deny'
                              AND dp.revoked_at IS NULL
                        )
                    )
                )
            )
        )
        WITH CHECK (
            current_setting('app.rls_bypass', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
        );
        """.strip(),
        "ALTER TABLE document_permissions ENABLE ROW LEVEL SECURITY;",
        "ALTER TABLE document_permissions FORCE ROW LEVEL SECURITY;",
        "DROP POLICY IF EXISTS document_permissions_tenant_isolation ON document_permissions;",
        """
        CREATE POLICY document_permissions_tenant_isolation ON document_permissions
        USING (
            current_setting('app.rls_bypass', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
        )
        WITH CHECK (
            current_setting('app.rls_bypass', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
        );
        """.strip(),
        "ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;",
        "ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;",
        "DROP POLICY IF EXISTS audit_logs_tenant_isolation ON audit_logs;",
        """
        CREATE POLICY audit_logs_tenant_isolation ON audit_logs
        USING (
            current_setting('app.rls_bypass', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
        )
        WITH CHECK (
            current_setting('app.rls_bypass', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer
        );
        """.strip(),
    ]


def is_postgresql_session(db: Session) -> bool:
    """Return True if the active SQLAlchemy session is backed by PostgreSQL."""
    bind = db.get_bind()
    return bind is not None and bind.dialect.name == "postgresql"


def apply_rls_context(
    db: Session,
    *,
    tenant_id: int,
    user_id: int,
    role: str,
    role_level: int,
    bypass: bool = False,
) -> bool:
    """Bind tenant, user, and RBAC clearance variables to the current PostgreSQL transaction.

    Returns True when PostgreSQL session variables were applied, False on non-Postgres backends.
    """
    if not is_postgresql_session(db):
        return False

    db.execute(
        text(
            "SELECT "
            "set_config('app.current_tenant_id', :tenant_id, true), "
            "set_config('app.current_user_id', :user_id, true), "
            "set_config('app.current_user_role', :role, true), "
            "set_config('app.current_role_level', :role_level, true), "
            "set_config('app.rls_bypass', :bypass, true)"
        ),
        {
            "tenant_id": str(tenant_id),
            "user_id": str(user_id),
            "role": role,
            "role_level": str(role_level),
            "bypass": "on" if bypass else "off",
        },
    )
    return True


def enable_rls_policies(db: Session) -> bool:
    """Apply all PostgreSQL RLS DDL statements on a PostgreSQL connection."""
    if not is_postgresql_session(db):
        return False

    for statement in get_rls_policy_statements():
        db.execute(text(statement))
    db.commit()
    return True
