"""Typed runtime configuration for polo-ai with fail-closed production checks."""

from __future__ import annotations

import os
from functools import lru_cache
from pydantic import BaseModel, Field, model_validator

FORBIDDEN_SECRET_SUBSTRINGS = (
    "change-me",
    "change_me",
    "changeme",
    "dev-secret",
    "placeholder",
    "default-secret",
    "insecure",
    "replace-me",
)


def _is_weak_secret(value: str) -> bool:
    stripped = (value or "").strip()
    if len(stripped) < 32:
        return True
    if set(stripped) == {"0"}:
        return True
    lower = stripped.lower()
    return any(token in lower for token in FORBIDDEN_SECRET_SUBSTRINGS)


def is_valid_s2s_secret(value: str | None) -> bool:
    """Fail-closed S2S secret validator: >=32 chars, non-all-zero, non-placeholder."""
    if not value or not isinstance(value, str):
        return False
    return not _is_weak_secret(value)


class Settings(BaseModel):
    """Typed environment settings for the polo-ai FastAPI & async worker service."""

    service_name: str = "polo-ai"
    service_version: str = "0.1.0"

    environment: str = Field(default="development")
    polo_ai_host: str = Field(default="0.0.0.0")
    polo_ai_port: int = Field(default=8000, ge=1, le=65535)

    # Internal platform dependencies
    polo_engine_url: str = Field(default="http://polo-engine:8090")
    odoo_url: str = Field(default="http://odoo:8069")
    redis_url: str = Field(default="")
    database_url: str = Field(default="")

    # External AI / OCR / Search vendor APIs
    cohere_api_key: str = Field(default="")
    cohere_base_url: str = Field(default="https://api.cohere.com")
    deepgram_api_key: str = Field(default="")
    deepgram_base_url: str = Field(default="https://api.deepgram.com")
    omniparse_base_url: str = Field(default="")
    omniparse_api_key: str = Field(default="")

    # 5 Direct LLM providers + Dust
    anthropic_api_key: str = Field(default="")
    anthropic_base_url: str = Field(default="https://api.anthropic.com")
    openai_api_key: str = Field(default="")
    openai_base_url: str = Field(default="https://api.openai.com/v1")
    kimi_api_key: str = Field(default="")
    kimi_base_url: str = Field(default="https://api.moonshot.cn/v1")
    nvidia_nim_api_key: str = Field(default="")
    nvidia_nim_base_url: str = Field(default="https://integrate.api.nvidia.com/v1")
    ollama_base_url: str = Field(default="http://ollama:11434")
    gemma_openai_compat: bool = Field(default=False)
    dust_api_key: str = Field(default="")
    dust_workspace_id: str = Field(default="")
    dust_base_url: str = Field(default="https://dust.tt")
    tavily_api_key: str = Field(default="")

    # SERUM governance & security controls
    serum_config_environment: str = Field(default="dev")
    polo_s2s_secret: str = Field(default="")
    polo_internal_s2s_secret: str = Field(default="")
    metrics_bearer_token: str = Field(default="")
    strict_pii_engine: bool = Field(default=False)

    # Hindsight per-tenant AI Agent Memory & Learning Engine
    hindsight_api_url: str = Field(default="")
    hindsight_api_key: str = Field(default="", repr=False)
    hindsight_default_max_tokens: int = Field(default=10000, ge=1)
    hindsight_timeout_seconds: float = Field(default=15.0, gt=0.1)

    # Operational limits
    max_document_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)
    extraction_timeout_seconds: float = Field(default=90.0, gt=0.1)
    http_timeout_seconds: float = Field(default=30.0, gt=0.1)
    default_daily_ai_cost_cap_micros: int = Field(default=50_000_000, ge=0)

    @model_validator(mode="after")
    def _sync_s2s_secret_aliases(self) -> Settings:
        """Keep canonical polo_s2s_secret and legacy polo_internal_s2s_secret synchronized."""
        canonical = self.polo_s2s_secret.strip()
        legacy = self.polo_internal_s2s_secret.strip()
        effective = canonical or legacy
        self.polo_s2s_secret = effective
        self.polo_internal_s2s_secret = effective
        self.hindsight_api_url = self.hindsight_api_url.strip().rstrip("/")
        return self

    @property
    def s2s_secret(self) -> str:
        """Return canonical S2S shared secret (POLO_S2S_SECRET with POLO_INTERNAL_S2S_SECRET fallback)."""
        return (self.polo_s2s_secret or self.polo_internal_s2s_secret).strip()

    @property
    def hindsight_enabled(self) -> bool:
        """Return True when Hindsight memory engine URL is configured."""
        return bool(self.hindsight_api_url.strip())

    @classmethod
    def from_env(cls) -> Settings:
        """Construct Settings from process environment variables."""
        raw_port = os.getenv("POLO_AI_PORT") or os.getenv("PORT") or "8000"
        raw_env = os.getenv("POLO_ENV") or os.getenv("ENVIRONMENT") or os.getenv("APP_ENV") or "development"
        raw_s2s = os.getenv("POLO_S2S_SECRET") or os.getenv("POLO_INTERNAL_S2S_SECRET") or ""
        return cls(
            environment=raw_env,
            polo_ai_host=os.getenv("POLO_AI_HOST", "0.0.0.0"),
            polo_ai_port=int(raw_port),
            polo_engine_url=os.getenv("POLO_ENGINE_URL", "http://polo-engine:8090").rstrip("/"),
            odoo_url=os.getenv("ODOO_URL", "http://odoo:8069").rstrip("/"),
            redis_url=os.getenv("REDIS_URL", ""),
            database_url=os.getenv("DATABASE_URL", ""),
            cohere_api_key=os.getenv("COHERE_API_KEY", ""),
            cohere_base_url=os.getenv("COHERE_BASE_URL", "https://api.cohere.com").rstrip("/"),
            deepgram_api_key=os.getenv("DEEPGRAM_API_KEY", ""),
            deepgram_base_url=os.getenv("DEEPGRAM_BASE_URL", "https://api.deepgram.com").rstrip("/"),
            omniparse_base_url=os.getenv("OMNIPARSE_BASE_URL", "").rstrip("/"),
            omniparse_api_key=os.getenv("OMNIPARSE_API_KEY", ""),
            anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", ""),
            anthropic_base_url=os.getenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/"),
            openai_api_key=os.getenv("OPENAI_API_KEY", ""),
            openai_base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
            kimi_api_key=os.getenv("KIMI_API_KEY", ""),
            kimi_base_url=os.getenv("KIMI_BASE_URL", "https://api.moonshot.cn/v1").rstrip("/"),
            nvidia_nim_api_key=os.getenv("NVIDIA_NIM_API_KEY", ""),
            nvidia_nim_base_url=os.getenv(
                "NVIDIA_NIM_BASE_URL", "https://integrate.api.nvidia.com/v1"
            ).rstrip("/"),
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://ollama:11434").rstrip("/"),
            gemma_openai_compat=os.getenv("GEMMA_OPENAI_COMPAT", "false").lower() == "true",
            dust_api_key=os.getenv("DUST_API_KEY", ""),
            dust_workspace_id=os.getenv("DUST_WORKSPACE_ID", ""),
            dust_base_url=os.getenv("DUST_BASE_URL", "https://dust.tt").rstrip("/"),
            tavily_api_key=os.getenv("TAVILY_API_KEY", ""),
            serum_config_environment=os.getenv("SERUM_CONFIG_ENVIRONMENT", "dev"),
            polo_s2s_secret=raw_s2s,
            polo_internal_s2s_secret=raw_s2s,
            metrics_bearer_token=os.getenv("METRICS_BEARER_TOKEN", ""),
            strict_pii_engine=os.getenv("STRICT_PII_ENGINE", "false").lower() == "true",
            hindsight_api_url=os.getenv("HINDSIGHT_API_URL", "").strip().rstrip("/"),
            hindsight_api_key=os.getenv("HINDSIGHT_API_KEY", "").strip(),
            hindsight_default_max_tokens=int(os.getenv("HINDSIGHT_DEFAULT_MAX_TOKENS", "10000")),
            hindsight_timeout_seconds=float(os.getenv("HINDSIGHT_TIMEOUT_SECONDS", "15.0")),
            max_document_bytes=int(os.getenv("MAX_DOCUMENT_BYTES", str(50 * 1024 * 1024))),
            extraction_timeout_seconds=float(os.getenv("EXTRACTION_TIMEOUT_SECONDS", "90.0")),
            http_timeout_seconds=float(os.getenv("HTTP_TIMEOUT_SECONDS", "30.0")),
            default_daily_ai_cost_cap_micros=int(
                os.getenv("DEFAULT_DAILY_AI_COST_CAP_MICROS", "50000000")
            ),
        )

    def validate_production_secrets(self) -> None:
        """Fail loud on missing or weak critical secrets when running in production."""
        if self.environment.lower() != "production":
            return
        if not is_valid_s2s_secret(self.s2s_secret):
            raise RuntimeError(
                "FATAL: POLO_S2S_SECRET (or POLO_INTERNAL_S2S_SECRET) must be set to a high-entropy "
                "secret (>=32 chars, non-zero, non-placeholder) in production."
            )
        if self.metrics_bearer_token and _is_weak_secret(self.metrics_bearer_token):
            raise RuntimeError(
                "FATAL: METRICS_BEARER_TOKEN must be high-entropy (>=32 chars) when configured in production."
            )
        if self.hindsight_api_key and any(
            token in self.hindsight_api_key.lower() for token in FORBIDDEN_SECRET_SUBSTRINGS
        ):
            raise RuntimeError(
                "FATAL: HINDSIGHT_API_KEY must not be a placeholder secret in production."
            )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached process Settings."""
    return Settings.from_env()
