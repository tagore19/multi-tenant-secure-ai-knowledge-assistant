"""Application configuration for Multi-Tenant Secure AI Knowledge Assistant."""

from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized environment-driven application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Multi-Tenant Secure AI Knowledge Assistant"
    app_version: str = "1.0.0"
    environment: str = "development"

    database_url: str = Field(
        default="postgresql+psycopg://assistant_user:assistant_password@localhost:5434/knowledge_assistant",
    )

    jwt_secret_key: str = Field(default="")
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 30
    refresh_token_expire_days: int = 7

    embedding_provider: str = "sentence-transformers"
    embedding_model_name: str = "all-MiniLM-L6-v2"
    embedding_dimension: int = 384

    llm_provider: str = "groq"
    groq_api_key: str = ""
    groq_model_name: str = "llama-3.3-70b-versatile"

    chunk_size: int = 500
    chunk_overlap: int = 80
    retrieval_top_k: int = 5

    enable_rls: bool = True


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
