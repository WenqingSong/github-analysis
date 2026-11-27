"""Select the configured transport for each AI mode."""

from __future__ import annotations

from typing import Final

from app.application.ai.provider_resolver import ProviderIdentity
from app.core.config import Settings
from app.domain.enums import AIMode
from app.domain.models.ai import LLMRequest, LLMResponse
from app.domain.ports.llm import LLMProvider, LLMProviderNotConfiguredError
from app.infrastructure.llm.mock_provider import (
    MOCK_MODEL_NAME,
    MOCK_PROVIDER_NAME,
    SCENARIOS,
    MockLLMProvider,
)
from app.infrastructure.llm.tokenhub import TokenHubProvider

REAL_UNAVAILABLE_PROVIDER: Final[str] = "real-unconfigured"
REAL_UNAVAILABLE_REASON: Final[str] = (
    "Configure AI_BASE_URL, AI_API_KEY and AI_MODEL to enable TokenHub advice."
)
_DISABLED_PROVIDER: Final[str] = "none"


class UnavailableRealProvider:
    """Safety net: claims ``real`` mode but refuses to produce any text."""

    mode: AIMode = AIMode.real

    def __init__(self, reason: str = REAL_UNAVAILABLE_REASON) -> None:
        self.provider = REAL_UNAVAILABLE_PROVIDER
        self._reason = reason

    async def generate(self, request: LLMRequest) -> LLMResponse:
        raise LLMProviderNotConfiguredError(self._reason)


class ProviderFactory:
    """``ProviderResolver`` implementation used by BE-09 assembly."""

    def __init__(
        self,
        *,
        mock_scenario: str = "success",
        mock_delay_ms: int = 0,
        mock_model: str = MOCK_MODEL_NAME,
        real_provider: LLMProvider | None = None,
        real_model: str = "",
        real_unavailable_reason: str = REAL_UNAVAILABLE_REASON,
    ) -> None:
        if mock_delay_ms < 0:
            raise ValueError("mock_delay_ms must be >= 0")
        self._mock_scenario = mock_scenario
        self._mock_delay_ms = mock_delay_ms
        self._mock_model = mock_model
        self._real_provider = real_provider
        self._real_model = real_model.strip()
        self._real_unavailable_reason = real_unavailable_reason

    @classmethod
    def from_settings(cls, settings: Settings) -> ProviderFactory:
        real_provider = None
        if settings.ai_real_available:
            real_provider = TokenHubProvider(
                base_url=settings.ai_base_url.strip(),
                api_key=settings.ai_api_key,
                model=settings.ai_model.strip(),
                timeout=settings.ai_timeout_seconds,
            )
        return cls(
            mock_scenario=settings.ai_mock_scenario,
            mock_delay_ms=settings.ai_mock_delay_ms,
            real_provider=real_provider,
            real_model=settings.ai_model,
        )

    @property
    def scenarios(self) -> tuple[str, ...]:
        return SCENARIOS

    # -- ProviderResolver ------------------------------------------------
    def resolve(self, mode: AIMode) -> ProviderIdentity:
        if mode is AIMode.mock:
            return ProviderIdentity(provider=MOCK_PROVIDER_NAME, model=self._mock_model, mode=mode)
        if mode is AIMode.real:
            provider_name = (
                self._real_provider.provider
                if self._real_provider is not None
                else REAL_UNAVAILABLE_PROVIDER
            )
            model = self._real_model or provider_name
            return ProviderIdentity(provider=provider_name, model=model, mode=mode)
        model = self._real_model or "not-configured"
        return ProviderIdentity(provider=_DISABLED_PROVIDER, model=model, mode=mode)

    def is_available(self, mode: AIMode) -> bool:
        if mode is AIMode.mock:
            return True
        if mode is AIMode.real:
            return self._real_provider is not None
        return False

    def create(self, mode: AIMode) -> LLMProvider:
        if mode is AIMode.mock:
            return MockLLMProvider(
                scenario=self._mock_scenario,
                delay_ms=self._mock_delay_ms,
                model=self._mock_model,
            )
        if mode is AIMode.real:
            return self._real_provider or UnavailableRealProvider(self._real_unavailable_reason)
        raise LLMProviderNotConfiguredError(
            "AI is disabled (AI_MODE=disabled); no provider is available"
        )


__all__ = [
    "REAL_UNAVAILABLE_PROVIDER",
    "REAL_UNAVAILABLE_REASON",
    "ProviderFactory",
    "UnavailableRealProvider",
]
