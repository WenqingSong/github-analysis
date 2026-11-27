"""MockLLMProvider behaviour: grounded content, determinism and every scenario."""

from __future__ import annotations

import json
import time
from uuid import UUID

import pytest

from app.application.ai import AISanitizer, ResponseValidator
from app.application.ai.errors import AIResponseInvalidError
from app.domain.enums import AIMode, AIStatus
from app.domain.ports.llm import LLMProviderError, LLMProviderTimeoutError
from app.infrastructure.llm import (
    MOCK_MODEL_NAME,
    MOCK_PROVIDER_NAME,
    SCENARIOS,
    MockLLMProvider,
    MockRateLimitedError,
    MockScenario,
)
from tests.unit.ai.support import build_service, make_ai_request


async def test_success_response_is_grounded_in_the_report(mixed_report) -> None:
    request, context = make_ai_request(mixed_report)
    provider = MockLLMProvider()

    response = await provider.generate(request)

    assert response.provider_mode is AIMode.mock
    assert response.simulated is True
    assert response.model == MOCK_MODEL_NAME
    assert response.provider == MOCK_PROVIDER_NAME
    assert response.request_id == request.request_id
    assert response.finish_reason == "stop"

    payload = json.loads(response.text)
    plan = payload["remediation_plan"]
    assert plan

    referenced = {UUID(value) for item in plan for value in item["related_finding_ids"]}
    assert referenced == {finding.id for finding in mixed_report.findings}
    assert {item["priority"] for item in plan} == {"CRITICAL", "HIGH", "MEDIUM"}

    for item in plan:
        assert set(item["affected_files"]) <= context.allowed_files
        assert item["affected_files"]
        assert item["title"] and item["description"]

    environment = payload["recommended_environment"]
    assert environment["language_runtime"].startswith("Python")
    assert environment["package_manager"] == "pip"
    assert any("requirements.txt" in command for command in environment["setup_commands"])

    limitations = " ".join(payload["limitations"])
    assert "deterministic scan summary" in limitations
    assert mixed_report.commit_sha[:12] in limitations
    # Provenance sentences belong to the advisor, not to the transport.
    assert "simulated" not in limitations.lower()


async def test_identical_input_produces_identical_output(mixed_report) -> None:
    request, _ = make_ai_request(mixed_report)
    provider = MockLLMProvider()

    first = await provider.generate(request)
    second = await provider.generate(request)

    assert first.text == second.text
    assert first.request_id == second.request_id


async def test_slow_response_scenario_delays_the_answer() -> None:
    provider = MockLLMProvider(scenario=MockScenario.slow_response.value, delay_ms=60)
    request, _ = make_ai_request_for_scenario()

    started = time.monotonic()
    response = await provider.generate(request)
    elapsed = time.monotonic() - started

    assert elapsed >= 0.05
    assert response.latency_ms == pytest.approx(60.0)
    assert json.loads(response.text)["summary"]


async def test_timeout_scenario_raises_timeout_error() -> None:
    provider = MockLLMProvider(scenario="timeout")
    request, _ = make_ai_request_for_scenario()

    with pytest.raises(LLMProviderTimeoutError):
        await provider.generate(request)


async def test_rate_limited_scenario_raises_retryable_provider_error() -> None:
    provider = MockLLMProvider(scenario="rate_limited")
    request, _ = make_ai_request_for_scenario()

    with pytest.raises(MockRateLimitedError) as excinfo:
        await provider.generate(request)
    assert isinstance(excinfo.value, LLMProviderError)


async def test_provider_error_scenario_raises_provider_error() -> None:
    provider = MockLLMProvider(scenario="provider_error")
    request, _ = make_ai_request_for_scenario()

    with pytest.raises(LLMProviderError):
        await provider.generate(request)


@pytest.mark.parametrize(
    ("scenario", "kind"),
    [("invalid_json", "invalid_json"), ("invalid_schema", "invalid_schema")],
)
async def test_malformed_scenarios_are_rejected_by_the_shared_validator(
    scenario: str, kind: str, mixed_report
) -> None:
    request, _ = make_ai_request(mixed_report)
    response = await MockLLMProvider(scenario=scenario).generate(request)

    with pytest.raises(AIResponseInvalidError) as excinfo:
        ResponseValidator().parse(response.text)

    assert excinfo.value.kind == kind


async def test_hallucination_scenario_invents_references(mixed_report) -> None:
    request, context = make_ai_request(mixed_report)
    response = await MockLLMProvider(scenario="hallucination").generate(request)

    payload = json.loads(response.text)
    item = payload["remediation_plan"][0]
    ghost_id = UUID(item["related_finding_ids"][0])
    assert ghost_id not in context.allowed_finding_ids
    assert set(item["affected_files"]).isdisjoint(context.allowed_files)


async def test_hallucination_is_rejected_end_to_end(mixed_report) -> None:
    harness = build_service(scenario="hallucination")

    advice = await harness.service.generate(mixed_report)

    assert advice.status is AIStatus.FAILED
    assert advice.error_code == "AI_RESPONSE_INVALID"
    assert advice.remediation_plan == ()
    assert advice.summary == ""
    assert "invalid_reference" in advice.limitations[0]


async def test_latency_and_token_accounting_are_reported(mixed_report) -> None:
    request, _ = make_ai_request(mixed_report)
    response = await MockLLMProvider(delay_ms=5).generate(request)

    assert response.prompt_tokens and response.prompt_tokens > 0
    assert response.completion_tokens and response.completion_tokens > 0
    assert response.latency_ms == pytest.approx(5.0)
    assert json.loads(response.text)["summary"]
    assert AISanitizer().sanitize(response.text).text


def test_unknown_scenario_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown mock scenario"):
        MockLLMProvider(scenario="not-a-scenario")


def test_negative_delay_is_rejected() -> None:
    with pytest.raises(ValueError, match="delay_ms"):
        MockLLMProvider(delay_ms=-1)


def test_scenario_matrix_is_closed() -> None:
    assert tuple(scenario.value for scenario in MockScenario) == SCENARIOS
    assert set(SCENARIOS) == {
        "success",
        "slow_response",
        "timeout",
        "rate_limited",
        "invalid_json",
        "invalid_schema",
        "provider_error",
        "hallucination",
    }


def make_ai_request_for_scenario():
    """Minimal request used by the transport-only scenario tests."""
    from tests.factories.builders import make_report

    return make_ai_request(make_report())
