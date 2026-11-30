"""Pytest configuration and shared fixtures for Multi-Tenant Secure AI Knowledge Assistant."""

from __future__ import annotations

import os
from pathlib import Path

os.environ["JWT_SECRET_KEY"] = "test-suite-jwt-secret-key-minimum-32-bytes!"
os.environ["EMBEDDING_PROVIDER"] = "hash"
os.environ["LLM_PROVIDER"] = "extractive"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.rate_limit import limiter
from app.database import Base, get_db
from app.main import app
from scripts.seed_database import seed_from_corpus

TEST_PASSWORD = "TestUserPass!123"
CORPUS_PATH = Path(__file__).resolve().parent.parent / "data" / "seed_corpus.json"


@pytest.fixture()
def db_engine():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def db_session(db_engine):
    TestingSessionLocal = sessionmaker(bind=db_engine, autoflush=False, autocommit=False)
    session = TestingSessionLocal()
    try:
        seed_from_corpus(session, corpus_path=CORPUS_PATH, default_password=TEST_PASSWORD)
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(db_session):
    limiter.reset()

    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        limiter.reset()


def login_and_get_tokens(client: TestClient, email: str, password: str = TEST_PASSWORD) -> dict:
    """Authenticate a seeded or newly created user and return token payload."""
    limiter.reset()
    response = client.post(
        "/auth/login",
        data={"username": email, "password": password},
    )
    assert response.status_code == 200, f"Login failed for {email}: {response.text}"
    return response.json()


def auth_headers(client: TestClient, email: str, password: str = TEST_PASSWORD) -> dict[str, str]:
    """Return Authorization Bearer headers for a user."""
    tokens = login_and_get_tokens(client, email, password)
    return {"Authorization": f"Bearer {tokens['access_token']}"}
