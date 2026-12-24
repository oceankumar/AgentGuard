"""Runtime configuration, read from ``AGENTGUARD_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AGENTGUARD_", extra="ignore")

    env: Literal["development", "test", "staging", "production"] = "development"
    secret_key: SecretStr
    database_url: SecretStr
    migration_url: SecretStr | None = None
    redis_url: SecretStr
    opa_url: str = "http://localhost:58181"
    opa_timeout_s: float = 1.0
    allowed_origins: str = "http://localhost:3000"
    allow_registration: bool = True
    metrics_token: SecretStr | None = None
    otlp_endpoint: str | None = None
    log_level: str = "INFO"

    db_pool_size: int = 20
    db_max_overflow: int = 10
    max_body_bytes: int = 512 * 1024
    max_output_bytes: int = 256 * 1024

    access_ttl_s: int = 30 * 60
    refresh_ttl_s: int = 14 * 86400
    approval_ttl_s: int = 15 * 60
    auth_attempts_per_minute: int = 10
    api_requests_per_minute: int = Field(default=1200, description="Per principal, management API")
    # Trust X-Forwarded-For only behind a proxy you control.
    trust_proxy: bool = False

    llm_base_url: str | None = None
    llm_model: str | None = None
    llm_api_key: SecretStr | None = None
    llm_timeout_s: float = 3.0

    @property
    def origins(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def secure_cookies(self) -> bool:
        return self.env in {"staging", "production"}

    @model_validator(mode="after")
    def _safe(self) -> Settings:
        key = self.secret_key.get_secret_value()
        if len(key) < 32 or key == "generate-me":
            raise ValueError("AGENTGUARD_SECRET_KEY must be at least 32 random characters")
        if self.env == "production" and any(o.startswith("http://") for o in self.origins):
            raise ValueError("production origins must use https")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
