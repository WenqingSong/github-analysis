"""Test doubles and builders local to the BE-08 AI tests.

Everything here is test-only. No double is registered in production and no
double bypasses the advisor: even the mock provider returns raw
``LLMResponse`` text that must pass the same parsing and business validation as
a future real model.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass

from app.application.ai import (
    AIAdviceCache,
    AIAdvisorService,
    AIConfig,
    AIContext,
    AIContextBuilder,
    PromptBuilder,
    ProviderIdentity,
    ProviderResolver,
)
from app.domain.enums import AIMode
from app.domain.models.ai import LLMRequest, LLMResponse
from app.domain.ports.llm import LLMProviderError
from app.infrastructure.llm import MockLLMProvider, ProviderFactory
from tests.fakes.fakes import FakeAIAdviceStore, FakeClock


@dataclass(frozen=True, slots=True)
class Harness:
    service: AIAdvisorService
    store: FakeAIAdviceStore
    clock: FakeClock


def build_service(
    *,
    mode: AIMode = AIMode.mock,
    scenario: str = "success",
    delay_ms: int = 0,
    timeout_seconds: float = 5.0,
    max_retries: int = 0,
    store: FakeAIAdviceStore | None = None,
    resolver: ProviderResolver | None = None,
    prompt_version: str | None = None,
    cache: AIAdviceCache | None = None,
    redactor=None,
    clock: FakeClock | None = None,
) -> Harness:
    """Build an advisor wired to the real mock provider factory."""
    resolved_store = store if store is not None else FakeAIAdviceStore()
    resolved_clock = clock if clock is not None else FakeClock()
    resolved_resolver: ProviderResolver = (
        resolver
        if resolver is not None
        else ProviderFactory(mock_scenario=scenario, mock_delay_ms=delay_ms)
    )
    service = AIAdvisorService(
        provider_resolver=resolved_resolver,
        advice_store=resolved_store,
        clock=resolved_clock,
        config=AIConfig(
            mode=mode,
            mock_scenario=scenario,
            mock_delay_ms=delay_ms,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
        ),
        redactor=redactor,
        prompt_builder=(
            PromptBuilder(prompt_version=prompt_version) if prompt_version is not None else None
        ),
        cache=cache,
    )
    return Harness(service=service, store=resolved_store, clock=resolved_clock)


_REQUEST_NAMESPACE = uuid.UUID("2b6d6f3a-5f53-4c37-9a1a-1f0c6a7d9e11")


def make_ai_request(report, *, prompt_version: str | None = None):
    """Build the exact ``LLMRequest`` the advisor would send for ``report``."""
    from app.domain.models.ai import LLMRequest

    context: AIContext = AIContextBuilder().build(report)
    builder = (
        PromptBuilder(prompt_version=prompt_version)
        if prompt_version is not None
        else PromptBuilder()
    )
    bundle = builder.build(context)
    request = LLMRequest(
        request_id=uuid.uuid5(_REQUEST_NAMESPACE, f"{report.id}|{bundle.prompt_version}"),
        prompt_version=bundle.prompt_version,
        system_prompt=bundle.system_prompt,
        user_prompt=bundle.user_prompt,
        response_schema_id=bundle.response_schema_id,
        max_tokens=bundle.max_tokens,
        temperature=bundle.temperature,
        metadata={"task": "ai_advice"},
    )
    return request, context


class CountingProvider:
    """Delegates rendering to the mock provider and counts calls."""

    mode: AIMode = AIMode.mock

    def __init__(self, *, inner: MockLLMProvider | None = None, model: str | None = None) -> None:
        self._inner = inner or MockLLMProvider()
        self._model = model or "repolens-mock-advice-test"
        self.calls: list[LLMRequest] = []

    @property
    def provider(self) -> str:
        return self._inner.provider

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls.append(request)
        response = await self._inner.generate(request)
        return response.model_copy(update={"model": self._model})


class FlakyProvider:
    """Fails the first ``failures`` calls, then behaves like the mock provider."""

    mode: AIMode = AIMode.mock
    provider = "mock-flaky"

    def __init__(self, *, failures: int = 1, model: str = "repolens-mock-advice-flaky") -> None:
        self._failures = failures
        self._model = model
        self._inner = MockLLMProvider()
        self.calls = 0

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        if self.calls <= self._failures:
            raise LLMProviderError("temporary mock provider failure")
        response = await self._inner.generate(request)
        return response.model_copy(update={"model": self._model})


class GatedProvider:
    """Blocks inside ``generate`` until the test releases the gate."""

    mode: AIMode = AIMode.mock
    provider = "mock-gated"

    def __init__(self, *, model: str = "repolens-mock-advice-gated") -> None:
        self._model = model
        self._inner = MockLLMProvider()
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.calls = 0

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        self.started.set()
        await self.release.wait()
        response = await self._inner.generate(request)
        return response.model_copy(update={"model": self._model})


class RealModeProvider:
    """Stands in for the BE-11 real provider: same text, real provenance."""

    mode: AIMode = AIMode.real
    provider = "real-test-double"

    def __init__(self, *, model: str = "real-test-model-1") -> None:
        self._model = model
        self._renderer = MockLLMProvider()
        self.calls: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls.append(request)
        rendered = await self._renderer.generate(request)
        return LLMResponse(
            request_id=request.request_id,
            provider=self.provider,
            model=self._model,
            provider_mode=AIMode.real,
            simulated=False,
            text=rendered.text,
            finish_reason="stop",
            latency_ms=1.0,
        )


class FixedResolver:
    """Returns one provider for one mode (used where the factory is irrelevant)."""

    def __init__(
        self,
        provider,
        *,
        mode: AIMode = AIMode.mock,
        model: str = "repolens-mock-advice-test",
        available: bool = True,
    ) -> None:
        self._provider = provider
        self._mode = mode
        self._model = model
        self._available = available

    def is_available(self, mode: AIMode) -> bool:
        return self._available and mode is self._mode

    def resolve(self, mode: AIMode) -> ProviderIdentity:
        return ProviderIdentity(provider=self._provider.provider, model=self._model, mode=mode)

    def create(self, mode: AIMode):
        return self._provider


class ExplodingResolver:
    """Fails the test if any provider method is consulted."""

    def is_available(self, mode: AIMode) -> bool:
        raise AssertionError(f"provider resolver must not be consulted (mode={mode.value})")

    def resolve(self, mode: AIMode) -> ProviderIdentity:
        raise AssertionError(f"provider resolver must not be consulted (mode={mode.value})")

    def create(self, mode: AIMode):
        raise AssertionError(f"provider resolver must not be consulted (mode={mode.value})")


__all__ = [
    "CountingProvider",
    "ExplodingResolver",
    "FixedResolver",
    "FlakyProvider",
    "GatedProvider",
    "Harness",
    "RealModeProvider",
    "build_service",
    "make_ai_request",
]
