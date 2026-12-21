"""Application configuration for Governed Memory Infrastructure (GMI)."""

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or defaults."""

    model_config = SettingsConfigDict(env_prefix="GMI_", env_file=".env", extra="ignore")

    app_name: str = "Governed Memory Infrastructure"
    environment: str = "development"
    storage_backend: Literal["postgres", "memory"] = "postgres"
    database_url: str = "postgresql+asyncpg://gmi:gmi@localhost:5432/gmi"

    # Security & Identity
    auth_mode: Literal["hybrid", "api_key", "jwt"] = "hybrid"
    jwt_secret: str = "dev-insecure-jwt-secret-change-in-production-32b"
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "gmi-control-plane"

    # Hybrid policy distribution & fail-closed cache
    policy_signing_key: str = "dev-insecure-policy-key-change-in-production-32b"
    policy_cache_ttl_seconds: int = 300
    fail_closed_on_expired_policy: bool = True

    # Rate limiting / quotas
    default_rate_limit_per_minute: int = 120
    default_write_quota_per_minute: int = 60

    # Embeddings & Retrieval
    embedding_provider: Literal["deterministic", "sentence_transformers", "openai_compatible"] = (
        "sentence_transformers"
    )
    embedding_dim: int = Field(default=384, ge=8)
    sentence_transformers_model: str = "all-MiniLM-L6-v2"
    embedding_api_url: str | None = None
    embedding_api_key: str | None = None
    embedding_model: str = "text-embedding-3-small"

    # Object storage
    object_store_dir: str = "./local_objects"

    # Outbox worker
    outbox_poll_interval_seconds: float = 1.0
    outbox_max_attempts: int = 5

    # Quarantine & Approval
    quarantine_approval_threshold: int = 1

    # Observability
    otel_enabled: bool = False
    otel_service_name: str = "governed-memory-data-plane"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
