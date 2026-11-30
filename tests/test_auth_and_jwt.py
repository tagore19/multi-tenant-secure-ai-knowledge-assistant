"""Authentication, JWT validation, refresh rotation, and session revocation tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi import HTTPException

from app.core.rate_limit import limiter
from app.core.security import (
    JWT_EXPIRE_MINUTES,
    create_access_token,
    decode_access_token,
    get_current_user_claims,
)
from tests.conftest import TEST_PASSWORD, auth_headers, login_and_get_tokens


def test_login_issues_jwt_and_refresh_token(client):
    tokens = login_and_get_tokens(client, "admin@acme-fintech.com")
    assert tokens["token_type"] == "bearer"
    payload = decode_access_token(tokens["access_token"])
    assert payload["role"] == "admin"
    assert payload["tenant_id"] == 1
    assert payload["token_version"] == 0
    issued = datetime.fromtimestamp(payload["iat"], timezone.utc)
    expires = datetime.fromtimestamp(payload["exp"], timezone.utc)
    assert expires - issued == timedelta(minutes=JWT_EXPIRE_MINUTES)


def test_login_rejects_wrong_password_and_logs_audit(client):
    limiter.reset()
    response = client.post(
        "/auth/login",
        data={"username": "employee@acme-fintech.com", "password": "WrongPassword!999"},
    )
    assert response.status_code == 401

    headers = auth_headers(client, "admin@acme-fintech.com")
    logs = client.get("/audit-logs?event_type=auth_login_failed", headers=headers).json()
    assert len(logs) >= 1
    assert logs[0]["status"] == "denied"


def test_login_rejects_inactive_user(client):
    admin_headers = auth_headers(client, "admin@acme-fintech.com")
    users = client.get("/users", headers=admin_headers).json()
    emp = next(u for u in users if u["email"] == "employee@acme-fintech.com")

    patch_resp = client.patch(f"/users/{emp['id']}", json={"is_active": False}, headers=admin_headers)
    assert patch_resp.status_code == 200

    limiter.reset()
    login_resp = client.post(
        "/auth/login",
        data={"username": "employee@acme-fintech.com", "password": TEST_PASSWORD},
    )
    assert login_resp.status_code == 401


def test_login_rate_limiting_blocks_brute_force(client):
    limiter.reset()
    responses = [
        client.post(
            "/auth/login",
            data={"username": "employee@acme-fintech.com", "password": "WrongPassword!999"},
        )
        for _ in range(6)
    ]
    assert all(r.status_code == 401 for r in responses[:5])
    assert responses[5].status_code == 429


def test_jwt_rejects_missing_and_malformed_tokens(client):
    missing = client.post("/rag/ask", json={"question": "What is our onboarding process?"})
    assert missing.status_code == 401

    malformed = client.post(
        "/rag/ask",
        json={"question": "What is our onboarding process?"},
        headers={"Authorization": "Bearer not-a-jwt"},
    )
    assert malformed.status_code == 401


def test_jwt_rejects_expired_and_invalid_signature_tokens():
    expired_token = create_access_token(
        user_id=1,
        tenant_id=1,
        role="admin",
        token_version=0,
        expires_delta=timedelta(minutes=-1),
    )
    with pytest.raises(HTTPException) as exc_expired:
        get_current_user_claims(expired_token)
    assert exc_expired.value.status_code == 401

    wrong_sig = jwt.encode(
        {
            "sub": "1",
            "tenant_id": 1,
            "role": "admin",
            "token_version": 0,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
        },
        "completely-wrong-signing-key-32-bytes!",
        algorithm="HS256",
    )
    with pytest.raises(HTTPException) as exc_sig:
        get_current_user_claims(wrong_sig)
    assert exc_sig.value.status_code == 401


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "1", "role": "admin", "token_version": 0},
        {"sub": "1", "tenant_id": 1, "token_version": 0},
        {"sub": "abc", "tenant_id": 1, "role": "admin", "token_version": 0},
        {"sub": "1", "tenant_id": True, "role": "admin", "token_version": 0},
        {"sub": "1", "tenant_id": 1, "role": "superadmin", "token_version": 0},
        {"sub": "1", "tenant_id": 1, "role": "admin", "token_version": -1},
    ],
)
def test_jwt_rejects_invalid_or_tampered_claims(claims):
    payload = {**claims, "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}
    token = jwt.encode(payload, "test-suite-jwt-secret-key-minimum-32-bytes!", algorithm="HS256")
    with pytest.raises(HTTPException) as exc_info:
        get_current_user_claims(token)
    assert exc_info.value.status_code == 401


def test_refresh_token_rotation_and_reuse_detection_revokes_all_sessions(client):
    initial = login_and_get_tokens(client, "manager@acme-fintech.com")
    rotated = client.post("/auth/refresh", json={"refresh_token": initial["refresh_token"]})
    assert rotated.status_code == 200
    rotated_data = rotated.json()
    assert rotated_data["refresh_token"] != initial["refresh_token"]

    # Reusing the old rotated token must trigger reuse detection and revoke the newly issued token too.
    reuse = client.post("/auth/refresh", json={"refresh_token": initial["refresh_token"]})
    assert reuse.status_code == 401

    subsequent = client.post("/auth/refresh", json={"refresh_token": rotated_data["refresh_token"]})
    assert subsequent.status_code == 401


def test_logout_revokes_refresh_token(client):
    tokens = login_and_get_tokens(client, "employee@novahealth.com")
    logout_resp = client.post("/auth/logout", json={"refresh_token": tokens["refresh_token"]})
    assert logout_resp.status_code == 200

    refresh_resp = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refresh_resp.status_code == 401


def test_change_password_bumps_token_version_and_invalidates_existing_jwt(client):
    tokens = login_and_get_tokens(client, "employee@vertex-cloud.com")
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    change_resp = client.post(
        "/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": "NewSecurePassword!999"},
        headers=headers,
    )
    assert change_resp.status_code == 200

    # Existing JWT must immediately fail due to incremented token_version.
    stale_call = client.get("/documents", headers=headers)
    assert stale_call.status_code == 401

    stale_refresh = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert stale_refresh.status_code == 401
