"""LLM transports (BE-08 mock, BE-11 real).

Only the mock provider exists in this build. No vendor SDK is imported and no
HTTP client is used, so the default test suite cannot reach a real model.
"""

from __future__ import annotations

from app.infrastructure.llm.factory import (
    REAL_UNAVAILABLE_PROVIDER,
    REAL_UNAVAILABLE_REASON,
    ProviderFactory,
    UnavailableRealProvider,
)
from app.infrastructure.llm.mock_provider import (
    DEFAULT_SLOW_RESPONSE_DELAY_MS,
    MOCK_MODEL_NAME,
    MOCK_PROVIDER_NAME,
    SCENARIOS,
    MockLLMProvider,
    MockRateLimitedError,
    MockScenario,
)

__all__ = [
    "DEFAULT_SLOW_RESPONSE_DELAY_MS",
    "MOCK_MODEL_NAME",
    "MOCK_PROVIDER_NAME",
    "REAL_UNAVAILABLE_PROVIDER",
    "REAL_UNAVAILABLE_REASON",
    "SCENARIOS",
    "MockLLMProvider",
    "MockRateLimitedError",
    "MockScenario",
    "ProviderFactory",
    "UnavailableRealProvider",
]
