"""3-level RBAC enforcement, user administration, and session revocation tests."""

from __future__ import annotations

import pytest

from tests.conftest import TEST_PASSWORD, auth_headers


def test_3_level_rbac_hierarchy_enforced_in_document_listing(client):
    emp_docs = client.get("/documents", headers=auth_headers(client, "employee@acme-fintech.com")).json()
    mgr_docs = client.get("/documents", headers=auth_headers(client, "manager@acme-fintech.com")).json()
    adm_docs = client.get("/documents", headers=auth_headers(client, "admin@acme-fintech.com")).json()

    assert len(emp_docs) == 12
    assert all(doc["access_level"] == 1 for doc in emp_docs)

    assert len(mgr_docs) == 24
    assert all(doc["access_level"] in {1, 2} for doc in mgr_docs)

    assert len(adm_docs) == 36
    assert {doc["access_level"] for doc in adm_docs} == {1, 2, 3}


def test_employee_cannot_access_manager_or_admin_endpoints(client):
    emp_headers = auth_headers(client, "employee@acme-fintech.com")

    assert client.get("/users", headers=emp_headers).status_code == 403
    assert client.get("/audit-logs", headers=emp_headers).status_code == 403
    assert (
        client.post(
            "/documents",
            json={"title": "Unauthorized Doc", "content": "Employee cannot ingest", "access_level": 1},
            headers=emp_headers,
        ).status_code
        == 403
    )


def test_manager_cannot_ingest_level_3_admin_document(client):
    mgr_headers = auth_headers(client, "manager@acme-fintech.com")

    blocked = client.post(
        "/documents",
        json={"title": "Board Only", "content": "Restricted board notes", "access_level": 3},
        headers=mgr_headers,
    )
    assert blocked.status_code == 403

    allowed = client.post(
        "/documents",
        json={"title": "Department Ops Note", "content": "Level 2 manager memo", "access_level": 2},
        headers=mgr_headers,
    )
    assert allowed.status_code == 201


@pytest.mark.parametrize("weak_password", ["alllowercase123!", "ALLUPPERCASE123!", "NoDigitsHere!!", "NoSpecialChar123", "Short1!"])
def test_admin_user_creation_rejects_weak_passwords(client, weak_password):
    admin_headers = auth_headers(client, "admin@acme-fintech.com")
    resp = client.post(
        "/users",
        json={"email": "new@acme-fintech.com", "password": weak_password, "role": "employee"},
        headers=admin_headers,
    )
    assert resp.status_code == 422


def test_admin_cannot_create_duplicate_email_or_escalate_to_admin(client):
    admin_headers = auth_headers(client, "admin@acme-fintech.com")

    dup = client.post(
        "/users",
        json={"email": "employee@acme-fintech.com", "password": "StrongPassword!123", "role": "employee"},
        headers=admin_headers,
    )
    assert dup.status_code == 409

    escalate = client.post(
        "/users",
        json={"email": "newadmin@acme-fintech.com", "password": "StrongPassword!123", "role": "admin"},
        headers=admin_headers,
    )
    assert escalate.status_code == 422


def test_admin_cannot_modify_or_delete_another_admin(client):
    admin_headers = auth_headers(client, "admin@acme-fintech.com")
    users = client.get("/users", headers=admin_headers).json()
    admin_user = next(u for u in users if u["role"] == "admin")

    assert client.patch(f"/users/{admin_user['id']}", json={"is_active": False}, headers=admin_headers).status_code == 403
    assert client.post(f"/users/{admin_user['id']}/revoke", headers=admin_headers).status_code == 403
    assert client.delete(f"/users/{admin_user['id']}", headers=admin_headers).status_code == 403


def test_admin_user_revocation_immediately_invalidates_active_jwt_and_refresh_tokens(client):
    admin_headers = auth_headers(client, "admin@novahealth.com")
    emp_login = client.post(
        "/auth/login",
        data={"username": "employee@novahealth.com", "password": TEST_PASSWORD},
    ).json()
    emp_headers = {"Authorization": f"Bearer {emp_login['access_token']}"}

    assert client.get("/documents", headers=emp_headers).status_code == 200

    users = client.get("/users", headers=admin_headers).json()
    emp_user = next(u for u in users if u["email"] == "employee@novahealth.com")

    revoke_resp = client.post(f"/users/{emp_user['id']}/revoke", headers=admin_headers)
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["is_active"] is False

    assert client.get("/documents", headers=emp_headers).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": emp_login["refresh_token"]}).status_code == 401


def test_cross_tenant_admin_cannot_list_update_revoke_or_delete_other_tenant_users(client):
    acme_admin_headers = auth_headers(client, "admin@acme-fintech.com")
    nova_admin_headers = auth_headers(client, "admin@novahealth.com")

    acme_users = client.get("/users", headers=acme_admin_headers).json()
    assert all(u["tenant_id"] == 1 for u in acme_users)

    nova_users = client.get("/users", headers=nova_admin_headers).json()
    nova_emp = next(u for u in nova_users if u["role"] == "employee")

    assert client.patch(f"/users/{nova_emp['id']}", json={"is_active": False}, headers=acme_admin_headers).status_code == 404
    assert client.post(f"/users/{nova_emp['id']}/revoke", headers=acme_admin_headers).status_code == 404
    assert client.delete(f"/users/{nova_emp['id']}", headers=acme_admin_headers).status_code == 404
