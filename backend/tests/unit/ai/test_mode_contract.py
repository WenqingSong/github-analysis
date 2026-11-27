"""AI mode semantics: mock by default, disabled never calls out, real is closed."""

from __future__ import annotations

import pytest

from app.application.ai import AIAdvisorService, AIConfig
from app.core.config import Settings
from app.core.versions import AI_PROMPT_VERSION
from app.domain.enums import AIMode, AIStatus
from app.domain.models.ai import AIAdvice, LLMRequest
from app.domain.ports.llm import LLMProvider, LLMProviderNotConfiguredError
from app.infrastructure.llm import (
    MOCK_MODEL_NAME,
    MOCK_PROVIDER_NAME,
    MockLLMProvider,
    ProviderFactory,
    UnavailableRealProvider,
)
from tests.factories.builders import make_llm_request
from tests.unit.ai.support import ExplodingResolver, build_service


def test_default_configuration_is_mock() -> None:
    settings = Settings(_env_file=None)
    assert settings.ai_mode is AIMode.mock
    assert AIConfig.from_settings(settings).mode is AIMode.mock
    assert settings.ai_real_available is False


async def test_default_service_generates_simulated_mock_advice(mixed_report) -> None:
    harness = build_service()

    advice = await harness.service.generate(mixed_report)

    assert isinstance(advice, AIAdvice)
    assert advice.status is AIStatus.COMPLETED
    assert advice.provider_mode is AIMode.mock
    assert advice.simulated is True
    assert advice.model == MOCK_MODEL_NAME
    assert "mock" in advice.model.lower()
    assert advice.prompt_version == AI_PROMPT_VERSION
    assert advice.summary
    assert advice.remediation_plan
    assert advice.report_id == mixed_report.id
    assert advice.created_at == harness.clock.now()


async def test_disabled_mode_never_consults_a_provider(mixed_report) -> None:
    harness = build_service(mode=AIMode.disabled, resolver=ExplodingResolver())

    advice = await harness.service.generate(mixed_report)

    assert advice.status is AIStatus.NOT_CONFIGURED
    assert advice.provider_mode is AIMode.disabled
    assert advice.error_code == "AI_NOT_CONFIGURED"
    assert advice.summary == ""
    assert advice.remediation_plan == ()
    assert advice.coding_prompt is None
    assert advice.limitations
    assert "disabled" in advice.limitations[0]
    # Nothing was written: a disabled deployment has no advice history.
    assert harness.store.items == []


async def test_disabled_advice_satisfies_the_frozen_contract(mixed_report) -> None:
    harness = build_service(mode=AIMode.disabled)

    advice = await harness.service.generate(mixed_report)
    rebuilt = AIAdvice.model_validate(advice.model_dump())

    assert rebuilt == advice
    assert rebuilt.provider_mode is AIMode.disabled


async def test_real_mode_is_explicitly_unavailable(mixed_report) -> None:
    factory = ProviderFactory()
    assert factory.is_available(AIMode.real) is False

    harness = build_service(mode=AIMode.real, resolver=factory)
    advice = await harness.service.generate(mixed_report)

    assert advice.status is AIStatus.FAILED
    assert advice.error_code == "AI_NOT_CONFIGURED"
    assert advice.provider_mode is AIMode.real
    assert advice.simulated is False
    assert advice.summary == ""
    assert advice.remediation_plan == ()
    assert advice.coding_prompt is None
    assert "no mock content was substituted" in advice.limitations[0]
    # The failure is persisted for observability, once.
    assert len(harness.store.items) == 1
    assert harness.store.items[0].status is AIStatus.FAILED


async def test_real_mode_provider_refuses_to_generate_mock_text() -> None:
    provider = ProviderFactory().create(AIMode.real)
    assert isinstance(provider, UnavailableRealProvider)
    assert provider.mode is AIMode.real

    with pytest.raises(LLMProviderNotConfiguredError):
        await provider.generate(make_llm_request())


def test_provider_factory_never_returns_mock_for_real_mode() -> None:
    factory = ProviderFactory()
    real = factory.create(AIMode.real)
    mock = factory.create(AIMode.mock)

    assert isinstance(mock, MockLLMProvider)
    assert mock.mode is AIMode.mock
    assert not isinstance(real, MockLLMProvider)
    assert factory.resolve(AIMode.real).provider != MOCK_PROVIDER_NAME
    assert factory.resolve(AIMode.mock).provider == MOCK_PROVIDER_NAME


def test_mock_provider_implements_the_llm_port() -> None:
    provider = MockLLMProvider()
    assert isinstance(provider, LLMProvider)
    assert provider.provider == MOCK_PROVIDER_NAME
    assert provider.mode is AIMode.mock
    assert callable(provider.generate)
    assert isinstance(make_llm_request(), LLMRequest)


def test_advisor_is_structurally_compatible_with_the_be07_seam() -> None:
    from app.application.services.report_service import AIAdvisor

    harness = build_service()
    assert isinstance(harness.service, AIAdvisor)
    assert isinstance(harness.service, AIAdvisorService)
