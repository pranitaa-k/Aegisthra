from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.db import normalize_database_url

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_REPO_DIR = _BACKEND_DIR.parent
_DEFAULT_SQLITE_URL = "sqlite:///./aegisthra_dev.db"


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables, .env, or root .env.local."""

    model_config = SettingsConfigDict(
        env_file=(_REPO_DIR / ".env.local", _BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    aegisthra_env: Literal["development", "test", "production"] = "development"
    aegisthra_database_url: str = _DEFAULT_SQLITE_URL
    database_url: str | None = None
    database_url_unpooled: str | None = None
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
    aegisthra_demo_mode_enabled: bool = True
    aegisthra_demo_rate_limit_per_10m: int = 10
    aegisthra_cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    aegisthra_cookie_secure: bool | None = None

    @property
    def effective_cookie_secure(self) -> bool:
        if self.aegisthra_cookie_secure is not None:
            return self.aegisthra_cookie_secure
        return self.aegisthra_env == "production"

    # Advisory AI intent-drift guardrail & agent LLM provider
    # "auto" prefers Gemini when AEGISTHRA_GEMINI_API_KEY is set, else OpenRouter, else offline
    aegisthra_ai_mode: Literal["auto", "offline", "ollama", "openrouter", "gemini"] = "auto"
    aegisthra_ai_guard_mode: Literal["auto", "heuristic", "llm"] = "auto"
    aegisthra_gemini_api_key: str | None = None
    aegisthra_gemini_model: str = "gemini-2.5-flash-lite"
    aegisthra_gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai"
    aegisthra_openrouter_api_key: str | None = None
    aegisthra_openrouter_model: str = "openrouter/free"
    aegisthra_openrouter_base_url: str = "https://openrouter.ai/api/v1"
    aegisthra_ollama_url: str = "http://127.0.0.1:11434"
    aegisthra_ai_model: str = "llama3.2:3b"

    @property
    def effective_ai_mode(self) -> Literal["offline", "ollama", "openrouter", "gemini"]:
        has_gemini = bool((self.aegisthra_gemini_api_key or "").strip())
        has_openrouter = bool((self.aegisthra_openrouter_api_key or "").strip())
        if self.aegisthra_ai_mode == "gemini":
            return "gemini" if has_gemini else "offline"
        if self.aegisthra_ai_mode == "openrouter":
            return "openrouter" if has_openrouter else "offline"
        if self.aegisthra_ai_mode == "auto":
            if has_gemini:
                return "gemini"
            if has_openrouter:
                return "openrouter"
            return "offline"
        return self.aegisthra_ai_mode

    @property
    def active_llm_model(self) -> str:
        mode = self.effective_ai_mode
        if mode == "gemini":
            return self.aegisthra_gemini_model
        if mode == "openrouter":
            return self.aegisthra_openrouter_model
        if mode == "ollama":
            return self.aegisthra_ai_model
        return "offline-heuristic"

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

    @property
    def effective_database_url(self) -> str:
        """
        Resolve runtime DB URL:
        - test env uses explicit aegisthra_database_url (isolated SQLite fixtures)
        - explicit non-default AEGISTHRA_DATABASE_URL wins
        - otherwise use Neon pooled DATABASE_URL when available, else local SQLite default
        """
        if self.aegisthra_env == "test":
            return normalize_database_url(self.aegisthra_database_url)
        if self.aegisthra_database_url and self.aegisthra_database_url != _DEFAULT_SQLITE_URL:
            return normalize_database_url(self.aegisthra_database_url)
        if self.database_url:
            return normalize_database_url(self.database_url)
        return normalize_database_url(self.aegisthra_database_url or _DEFAULT_SQLITE_URL)

    @property
    def effective_migration_database_url(self) -> str:
        """Prefer direct unpooled Postgres connection for Alembic schema migrations."""
        if self.aegisthra_env == "test":
            return normalize_database_url(self.aegisthra_database_url)
        if self.aegisthra_database_url and self.aegisthra_database_url != _DEFAULT_SQLITE_URL:
            return normalize_database_url(self.aegisthra_database_url)
        if self.database_url_unpooled:
            return normalize_database_url(self.database_url_unpooled)
        if self.database_url:
            return normalize_database_url(self.database_url)
        return normalize_database_url(self.aegisthra_database_url or _DEFAULT_SQLITE_URL)


@lru_cache
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
