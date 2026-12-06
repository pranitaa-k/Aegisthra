from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables or local .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    aegisthra_env: Literal["development", "test", "production"] = "development"
    aegisthra_database_url: str = "sqlite:///./aegisthra_dev.db"
    aegisthra_operator_key: str = Field(..., min_length=16)

    aegisthra_key_id: str = "k1-2026-12"
    aegisthra_ed25519_private_key_pem: str | None = None
    aegisthra_ed25519_public_key_pem: str | None = None

    aegisthra_issuer: str = "aegisthra-control-plane"
    aegisthra_audience: str = "aegisthra-gateway"
    aegisthra_policy_version: str = "v1"
    aegisthra_max_token_ttl_seconds: int = 900
    aegisthra_max_calls_cap: int = 100
    aegisthra_cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Advisory AI intent-drift guardrail (offline-first by default)
    aegisthra_ai_mode: Literal["offline", "ollama"] = "offline"
    aegisthra_ollama_url: str = "http://127.0.0.1:11434"
    aegisthra_ai_model: str = "llama3.2:3b"

    @field_validator("aegisthra_operator_key")
    @classmethod
    def validate_operator_key(cls, v: str) -> str:
        stripped = v.strip()
        if len(stripped) < 16:
            raise ValueError("AEGISTHRA_OPERATOR_KEY must be at least 16 characters.")
        return stripped

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.aegisthra_cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
