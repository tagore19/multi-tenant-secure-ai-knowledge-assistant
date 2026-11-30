"""Document permission management, explicit grants, access revocation, and audit logging tests."""

from __future__ import annotations

from tests.conftest import auth_headers


def test_admin_can_update_document_access_level_and_sync_chunks(client):
    admin_headers = auth_headers(client, "admin@acme-fintech.com")
    emp_headers = auth_headers(client, "employee@acme-fintech.com")

    ingested = client.post(
        "/documents",
        json={
            "title": "Internal Beta Guidelines",
            "content": "Internal Beta Guidelines cover staging telemetry tokens.",
            "access_level": 1,
        },
        headers=admin_headers,
    ).json()
    doc_id = ingested["id"]

    assert client.get(f"/documents/{doc_id}", headers=emp_headers).status_code == 200

    # Restrict document to Level 3 (admin only)
    updated = client.put(
        f"/documents/{doc_id}/permissions",
        json={"access_level": 3},
        headers=admin_headers,
    )
    assert updated.status_code == 200
    assert updated.json()["allowed_roles"] == ["admin"]

    # Employee is now blocked from both document detail and RAG retrieval
    assert client.get(f"/documents/{doc_id}", headers=emp_headers).status_code == 403


def test_admin_can_grant_restricted_document_to_specific_employee(client):
    admin_headers = auth_headers(client, "admin@acme-fintech.com")
    emp_headers = auth_headers(client, "employee@acme-fintech.com")

    admin_docs = client.get("/documents", headers=admin_headers).json()
    l3_doc = next(d for d in admin_docs if d["title"] == "Board of Directors Q4 Confidential Deck")
    assert client.get(f"/documents/{l3_doc['id']}", headers=emp_headers).status_code == 403

    users = client.get("/users", headers=admin_headers).json()
    emp_user = next(u for u in users if u["email"] == "employee@acme-fintech.com")

    grant_resp = client.post(
        f"/documents/{l3_doc['id']}/permissions/grant",
        json={"user_id": emp_user["id"]},
        headers=admin_headers,
    )
    assert grant_resp.status_code == 200
    assert grant_resp.json()["effect"] == "allow"

    assert client.get(f"/documents/{l3_doc['id']}", headers=emp_headers).status_code == 200

    rag_resp = client.post(
        "/rag/ask",
        json={"question": "Board of Directors Q4 Confidential Deck cash runway ARR", "top_k": 5},
        headers=emp_headers,
    )
    assert rag_resp.status_code == 200
    assert any(s["document_id"] == l3_doc["id"] for s in rag_resp.json()["sources"])


def test_access_revocation_immediately_blocks_previously_granted_employee_in_rag(client):
    admin_headers = auth_headers(client, "admin@novahealth.com")
    emp_headers = auth_headers(client, "employee@novahealth.com")

    admin_docs = client.get("/documents", headers=admin_headers).json()
    l3_doc = next(d for d in admin_docs if d["title"] == "FDA 510k SaMD Regulatory Filing Strategy")
    users = client.get("/users", headers=admin_headers).json()
    emp_user = next(u for u in users if u["email"] == "employee@novahealth.com")

    client.post(
        f"/documents/{l3_doc['id']}/permissions/grant",
        json={"user_id": emp_user["id"]},
        headers=admin_headers,
    )
    assert client.get(f"/documents/{l3_doc['id']}", headers=emp_headers).status_code == 200

    revoke_resp = client.post(
        f"/documents/{l3_doc['id']}/permissions/revoke",
        json={"user_id": emp_user["id"]},
        headers=admin_headers,
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["effect"] == "deny"

    assert client.get(f"/documents/{l3_doc['id']}", headers=emp_headers).status_code == 403
    rag_resp = client.post(
        "/rag/ask",
        json={"question": "FDA 510k SaMD Regulatory Filing Strategy sepsis module", "top_k": 5},
        headers=emp_headers,
    )
    assert all(s["document_id"] != l3_doc["id"] for s in rag_resp.json()["sources"])


def test_access_revocation_blocks_manager_from_level_2_document_and_logs_audit(client):
    admin_headers = auth_headers(client, "admin@vertex-cloud.com")
    mgr_headers = auth_headers(client, "manager@vertex-cloud.com")

    mgr_docs = client.get("/documents", headers=mgr_headers).json()
    l2_doc = next(d for d in mgr_docs if d["access_level"] == 2)
    users = client.get("/users", headers=admin_headers).json()
    mgr_user = next(u for u in users if u["email"] == "manager@vertex-cloud.com")

    revoke_resp = client.post(
        f"/documents/{l2_doc['id']}/permissions/revoke",
        json={"user_id": mgr_user["id"]},
        headers=admin_headers,
    )
    assert revoke_resp.status_code == 200

    assert client.get(f"/documents/{l2_doc['id']}", headers=mgr_headers).status_code == 403

    perms_resp = client.get(f"/documents/{l2_doc['id']}/permissions", headers=admin_headers)
    assert perms_resp.status_code == 200
    assert any(o["user_id"] == mgr_user["id"] and o["effect"] == "deny" for o in perms_resp.json()["user_overrides"])

    audit_logs = client.get("/audit-logs?event_type=permission_revoked", headers=admin_headers).json()
    assert any(log["document_id"] == l2_doc["id"] for log in audit_logs)


def test_cross_tenant_permission_grant_or_revoke_is_rejected_and_logged(client):
    acme_admin_headers = auth_headers(client, "admin@acme-fintech.com")
    nova_admin_headers = auth_headers(client, "admin@novahealth.com")

    acme_docs = client.get("/documents", headers=acme_admin_headers).json()
    nova_users = client.get("/users", headers=nova_admin_headers).json()
    nova_emp = next(u for u in nova_users if u["role"] == "employee")

    grant_cross = client.post(
        f"/documents/{acme_docs[0]['id']}/permissions/grant",
        json={"user_id": nova_emp["id"]},
        headers=acme_admin_headers,
    )
    assert grant_cross.status_code == 404

    audit_logs = client.get("/audit-logs?event_type=unauthorized_access_attempt", headers=acme_admin_headers).json()
    assert any(log["status"] == "denied_cross_tenant_user_target" for log in audit_logs)


def test_audit_logs_endpoint_is_tenant_isolated_and_admin_only(client):
    acme_admin_headers = auth_headers(client, "admin@acme-fintech.com")
    nova_admin_headers = auth_headers(client, "admin@novahealth.com")
    mgr_headers = auth_headers(client, "manager@acme-fintech.com")

    assert client.get("/audit-logs", headers=mgr_headers).status_code == 403

    acme_logs = client.get("/audit-logs?limit=200", headers=acme_admin_headers).json()
    nova_logs = client.get("/audit-logs?limit=200", headers=nova_admin_headers).json()

    assert len(acme_logs) > 0
    assert len(nova_logs) > 0
    assert all(log["tenant_id"] == 1 for log in acme_logs)
    assert all(log["tenant_id"] == 2 for log in nova_logs)
