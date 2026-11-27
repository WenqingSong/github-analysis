"""AI runtime configuration (mode, mock scenario, timeout, retries).

Mirrors ``app.core.config.Settings`` without importing FastAPI or any adapter,
so tests and :class:`AIAdvisorService` can be constructed with an explicit,
immutable configuration object.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.config import Settings
from app.domain.enums import AIMode


@dataclass(frozen=True, slots=True)
class AIConfig:
    """Immutable AI behaviour settings."""

    mode: AIMode = AIMode.mock
    mock_scenario: str = "success"
    mock_delay_ms: int = 0
    timeout_seconds: float = 60.0
    max_retries: int = 2
    retry_backoff_seconds: float = 0.0
    unavailable_model_label: str = "not-configured"

    def __post_init__(self) -> None:
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")
        if self.max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if self.mock_delay_ms < 0:
            raise ValueError("mock_delay_ms must be >= 0")
        if self.retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds must be >= 0")
        if not self.unavailable_model_label:
            raise ValueError("unavailable_model_label must not be empty")

    @classmethod
    def from_settings(cls, settings: Settings) -> AIConfig:
        return cls(
            mode=settings.ai_mode,
            mock_scenario=settings.ai_mock_scenario,
            mock_delay_ms=settings.ai_mock_delay_ms,
            timeout_seconds=settings.ai_timeout_seconds,
            max_retries=settings.ai_max_retries,
            unavailable_model_label=settings.ai_model.strip() or "not-configured",
        )


__all__ = ["AIConfig"]
