"""Cross-tenant isolation, unauthorized access, and PostgreSQL RLS security test suite."""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app.core.rls import RLS_PROTECTED_TABLES, apply_rls_context, get_rls_policy_statements
from app.services.embeddings import create_embedding
from app.services.retrieval import search_authorized_chunks
from tests.conftest import auth_headers


@pytest.mark.parametrize(
    ("query_tenant_id", "forbidden_query"),
    [
        (1, "NovaCare Clinical Platform HL7 FHIR R4 hospital networks"),
        (1, "VertexMesh Control Plane Kubernetes SPIFFE mTLS"),
        (2, "AcmePay Settlement Engine Project Falcon Series C"),
        (2, "VertexMesh Control Plane StreamLog eBPF tracing"),
        (3, "AcmePay Settlement Engine PCI-DSS HSM rotation"),
        (3, "NovaCare Clinical Platform FDA 510k SaMD sepsis"),
    ],
)
def test_no_cross_tenant_data_leakage_across_all_3_tenants(db_session, query_tenant_id, forbidden_query):
    results = search_authorized_chunks(
        db_session,
        query_embedding=create_embedding(forbidden_query),
        tenant_id=query_tenant_id,
        user_id=query_tenant_id * 3 - 2,  # admin user id for that tenant
        role="admin",
        limit=10,
    )
    assert all(item.chunk.tenant_id == query_tenant_id for item in results)


def test_direct_document_endpoint_blocks_cross_tenant_and_insufficient_role_with_audit(client):
    acme_admin_headers = auth_headers(client, "admin@acme-fintech.com")
    nova_admin_headers = auth_headers(client, "admin@novahealth.com")
    nova_emp_headers = auth_headers(client, "employee@novahealth.com")

    acme_doc = client.get("/documents", headers=acme_admin_headers).json()[0]
    nova_l3_doc = next(
        d for d in client.get("/documents", headers=nova_admin_headers).json() if d["access_level"] == 3
    )

    # Cross-tenant direct read must return 404 (no resource existence disclosure)
    cross_read = client.get(f"/documents/{acme_doc['id']}", headers=nova_admin_headers)
    assert cross_read.status_code == 404

    # Same-tenant insufficient RBAC must return 403
    rbac_read = client.get(f"/documents/{nova_l3_doc['id']}", headers=nova_emp_headers)
    assert rbac_read.status_code == 403

    logs = client.get("/audit-logs?event_type=unauthorized_access_attempt", headers=nova_admin_headers).json()
    statuses = {log["status"] for log in logs}
    assert "denied_cross_tenant_or_missing" in statuses
    assert "denied_insufficient_permissions" in statuses


def test_postgresql_rls_ddl_covers_all_sensitive_tables_with_force_rls():
    ddl = "\n".join(get_rls_policy_statements())
    for table in RLS_PROTECTED_TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in ddl
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in ddl
        assert f"CREATE POLICY" in ddl


def test_postgresql_rls_policies_enforce_tenant_rbac_and_deny_overrides():
    ddl = "\n".join(get_rls_policy_statements())
    assert "app.current_tenant_id" in ddl
    assert "app.current_user_id" in ddl
    assert "app.current_user_role" in ddl
    assert "app.current_role_level" in ddl
    assert "dp.effect = 'allow'" in ddl
    assert "dp.effect = 'deny'" in ddl
    assert "dp.revoked_at IS NULL" in ddl


def test_apply_rls_context_executes_set_config_on_postgresql_dialect():
    executed_statements: list[tuple[str, dict]] = []

    class FakeDialect:
        name = "postgresql"

    class FakeBind:
        dialect = FakeDialect()

    class FakePGSession:
        def get_bind(self):
            return FakeBind()

        def execute(self, stmt, params=None):
            executed_statements.append((str(stmt), params or {}))

    applied = apply_rls_context(
        FakePGSession(),  # type: ignore[arg-type]
        tenant_id=2,
        user_id=5,
        role="manager",
        role_level=2,
    )
    assert applied is True
    assert len(executed_statements) == 1
    sql_text, params = executed_statements[0]
    assert "set_config('app.current_tenant_id'" in sql_text
    assert params["tenant_id"] == "2"
    assert params["user_id"] == "5"
    assert params["role"] == "manager"
    assert params["role_level"] == "2"
    assert params["bypass"] == "off"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/users"),
        ("POST", "/users"),
        ("GET", "/documents"),
        ("POST", "/documents"),
        ("GET", "/documents/1"),
        ("PUT", "/documents/1/permissions"),
        ("POST", "/documents/1/permissions/grant"),
        ("POST", "/documents/1/permissions/revoke"),
        ("POST", "/rag/ask"),
        ("GET", "/audit-logs"),
    ],
)
def test_unauthenticated_requests_rejected_across_all_protected_endpoints(client, method, path):
    response = client.request(method, path)
    assert response.status_code == 401
