"""Centralised configuration (Pydantic Settings).

``AI_MODE`` is the only AI mode switch: there is deliberately no ``AI_ENABLED``
to avoid contradictory configuration.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.versions import SCAN_POLICY_VERSION
from app.domain.enums import AIMode

#: Used only when ``APP_ENV`` is not production. Production requires an
#: explicit ``EVIDENCE_HMAC_KEY``; a public default would make secret hashes
#: reversible by brute force.
DEV_EVIDENCE_HMAC_KEY = "repolens-dev-insecure-hmac-key-do-not-use-in-production"

_ALLOWED_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}
_PRODUCTION_ENVS = {"production", "prod"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- application -------------------------------------------------------
    app_name: str = "RepoLens"
    app_env: str = "development"
    app_port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"

    # --- persistence -------------------------------------------------------
    database_url: str = "sqlite:///./data/repolens.db"
    work_dir: Path = Path("/app/work")

    # --- github ------------------------------------------------------------
    github_token: SecretStr = SecretStr("")
    github_timeout_seconds: float = Field(default=60.0, gt=0, le=300)
    github_api_base_url: str = "https://api.github.com"
    github_archive_base_url: str = "https://codeload.github.com"

    # --- scan limits -------------------------------------------------------
    scan_max_archive_mb: int = Field(default=100, ge=1, le=2048)
    scan_max_extracted_mb: int = Field(default=500, ge=1, le=8192)
    scan_max_files: int = Field(default=20000, ge=1, le=200_000)
    scan_max_file_mb: float = Field(default=2.0, gt=0, le=64)
    scan_timeout_seconds: int = Field(default=180, ge=10, le=3600)
    scan_max_concurrent: int = Field(default=3, ge=1, le=8)
    scan_max_queued: int = Field(default=20, ge=1, le=200)

    # --- ai ----------------------------------------------------------------
    ai_mode: AIMode = AIMode.mock
    ai_mock_scenario: str = "success"
    ai_mock_delay_ms: int = Field(default=0, ge=0, le=60000)
    ai_timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    ai_max_retries: int = Field(default=2, ge=0, le=5)
    ai_base_url: str = ""
    ai_api_key: SecretStr = SecretStr("")
    ai_model: str = ""

    # --- security ----------------------------------------------------------
    evidence_hmac_key: SecretStr = SecretStr("")
    cors_origins: str = ""

    # --- derived properties ------------------------------------------------
    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() in _PRODUCTION_ENVS

    @property
    def cors_origin_list(self) -> tuple[str, ...]:
        return tuple(item.strip() for item in self.cors_origins.split(",") if item.strip())

    @property
    def database_path(self) -> Path:
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            raise ValueError("Only sqlite:/// URLs are supported by this build")
        return Path(self.database_url[len(prefix) :]).expanduser()

    @property
    def github_token_value(self) -> str:
        return self.github_token.get_secret_value().strip()

    @property
    def ai_provider_configured(self) -> bool:
        return bool(
            self.ai_base_url.strip()
            and self.ai_api_key.get_secret_value().strip()
            and self.ai_model.strip()
        )

    @property
    def ai_real_available(self) -> bool:
        """Real mode is available only with explicit provider configuration."""
        return self.ai_mode is AIMode.real and self.ai_provider_configured

    @property
    def evidence_hmac_key_bytes(self) -> bytes:
        raw = self.evidence_hmac_key.get_secret_value().strip()
        if raw:
            return raw.encode("utf-8")
        if self.is_production:
            raise RuntimeError("EVIDENCE_HMAC_KEY must be configured in production")
        return DEV_EVIDENCE_HMAC_KEY.encode("utf-8")

    # --- limits as bytes ---------------------------------------------------
    @property
    def scan_max_archive_bytes(self) -> int:
        return self.scan_max_archive_mb * 1024 * 1024

    @property
    def scan_max_extracted_bytes(self) -> int:
        return self.scan_max_extracted_mb * 1024 * 1024

    @property
    def scan_max_file_bytes(self) -> int:
        return int(self.scan_max_file_mb * 1024 * 1024)

    # --- validators --------------------------------------------------------
    @field_validator("app_env")
    @classmethod
    def _normalize_env(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("log_level")
    @classmethod
    def _normalize_log_level(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in _ALLOWED_LOG_LEVELS:
            raise ValueError(f"LOG_LEVEL must be one of {sorted(_ALLOWED_LOG_LEVELS)}")
        return normalized

    @field_validator("ai_mode", mode="before")
    @classmethod
    def _normalize_ai_mode(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @model_validator(mode="after")
    def _validate_cross_field(self) -> Settings:
        if self.scan_max_extracted_mb < self.scan_max_archive_mb:
            raise ValueError("SCAN_MAX_EXTRACTED_MB must be >= SCAN_MAX_ARCHIVE_MB")
        if self.scan_max_concurrent > 8:
            raise ValueError("SCAN_MAX_CONCURRENT must be <= 8")
        if self.is_production and not self.evidence_hmac_key.get_secret_value().strip():
            raise ValueError("EVIDENCE_HMAC_KEY is required when APP_ENV=production")
        if self.is_production and not self.github_token_value:
            # Not fatal, but anonymous limits (60/h) are unusable in production.
            pass
        return self

    def public_dict(self) -> dict[str, str | int | float | bool | None]:
        """Safe projection for logs and diagnostics (never contains secrets)."""
        return {
            "app_env": self.app_env,
            "ai_mode": self.ai_mode.value,
            "scan_max_concurrent": self.scan_max_concurrent,
            "scan_timeout_seconds": self.scan_timeout_seconds,
            "scan_policy_version": SCAN_POLICY_VERSION,
            "github_token_configured": bool(self.github_token_value),
            "ai_provider_configured": self.ai_provider_configured,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    """Test helper: drop the cached settings instance."""
    get_settings.cache_clear()


__all__ = ["DEV_EVIDENCE_HMAC_KEY", "Settings", "get_settings", "reset_settings_cache"]
