"""AI cache: key isolation, success-only storage and failure semantics."""

from __future__ import annotations

import uuid

from app.application.ai import AIAdviceCache, AICacheKey
from app.domain.enums import AIMode, AIStatus
from app.domain.models.ai import AIAdvice
from app.infrastructure.llm import MOCK_MODEL_NAME
from tests.factories.builders import make_ai_advice, make_finding, make_report
from tests.unit.ai.support import (
    CountingProvider,
    FixedResolver,
    FlakyProvider,
    RealModeProvider,
    build_service,
)


def test_cache_key_covers_every_isolation_dimension() -> None:
    base = {
        "report_id": uuid.uuid4(),
        "provider_mode": AIMode.mock,
        "provider": "mock",
        "model": MOCK_MODEL_NAME,
        "prompt_version": "1.0.0",
        "context_hash": "a" * 64,
    }
    key = AICacheKey(**base)
    assert key.digest == AICacheKey(**base).digest

    variations = {
        "report_id": uuid.uuid4(),
        "provider_mode": AIMode.real,
        "provider": "other-provider",
        "model": "other-model",
        "prompt_version": "2.0.0",
        "context_hash": "b" * 64,
    }
    for name, value in variations.items():
        other = AICacheKey(**{**base, name: value})
        assert other.digest != key.digest, f"{name} must isolate the cache entry"


def test_cache_refuses_failed_advice() -> None:
    cache = AIAdviceCache()
    report_id = uuid.uuid4()
    failed = AIAdvice.model_validate(
        {
            **make_ai_advice(report_id=report_id).model_dump(),
            "status": AIStatus.FAILED,
            "summary": "",
            "error_code": "AI_PROVIDER_FAILED",
        }
    )
    key = AICacheKey(
        report_id=report_id,
        provider_mode=failed.provider_mode,
        provider="mock",
        model=failed.model,
        prompt_version=failed.prompt_version,
        context_hash="a" * 64,
    )

    cache.put(key, failed)

    assert len(cache) == 0
    assert cache.get(key) is None


def test_cache_is_bounded() -> None:
    cache = AIAdviceCache(max_entries=2)
    entries = []
    for index in range(3):
        report_id = uuid.uuid4()
        advice = make_ai_advice(report_id=report_id)
        key = AICacheKey(
            report_id=report_id,
            provider_mode=AIMode.mock,
            provider="mock",
            model=advice.model,
            prompt_version=advice.prompt_version,
            context_hash=f"{index:064d}",
        )
        cache.put(key, advice)
        entries.append(key)

    assert len(cache) == 2
    assert cache.get(entries[0]) is None
    assert cache.get(entries[2]) is not None


async def test_mock_result_never_answers_a_real_mode_request(mixed_report) -> None:
    mock_provider = CountingProvider()
    mock_harness = build_service(resolver=FixedResolver(mock_provider))
    mock_advice = await mock_harness.service.generate(mixed_report)

    real_provider = RealModeProvider()
    real_harness = build_service(
        mode=AIMode.real,
        resolver=FixedResolver(real_provider, mode=AIMode.real, model="real-test-model-1"),
        store=mock_harness.store,
    )
    real_advice = await real_harness.service.generate(mixed_report)

    assert mock_advice.provider_mode is AIMode.mock and mock_advice.simulated is True
    assert real_advice.provider_mode is AIMode.real and real_advice.simulated is False
    assert real_advice.id != mock_advice.id
    assert len(real_provider.calls) == 1
    assert real_advice.model == "real-test-model-1"
    assert real_advice.summary
    # The mock row is untouched and still the latest mock advice.
    latest_mock = mock_harness.store.get_latest(mixed_report.id, mode=AIMode.mock)
    assert latest_mock is not None and latest_mock.id == mock_advice.id


async def test_prompt_version_change_invalidates_the_cache(mixed_report) -> None:
    provider = CountingProvider()
    harness = build_service(resolver=FixedResolver(provider), prompt_version="1.0.0")
    await harness.service.generate(mixed_report)

    upgraded_provider = CountingProvider()
    upgraded = build_service(
        resolver=FixedResolver(upgraded_provider),
        prompt_version="2.0.0",
        store=harness.store,
    )
    advice = await upgraded.service.generate(mixed_report)

    assert len(upgraded_provider.calls) == 1
    assert advice.prompt_version == "2.0.0"


async def test_changed_report_content_invalidates_the_cache(mixed_report) -> None:
    provider = CountingProvider()
    harness = build_service(resolver=FixedResolver(provider))

    await harness.service.generate(mixed_report)
    changed = make_report(
        report_id=mixed_report.id,
        findings=(
            *mixed_report.findings,
            make_finding(
                rule_id="COMP-LICENSE-001",
                title="Licence file is missing",
                description="No licence file was found in the repository.",
                path="LICENSE",
            ),
        ),
    )
    await harness.service.generate(changed)

    assert len(provider.calls) == 2


async def test_failure_is_never_served_from_the_cache(mixed_report) -> None:
    provider = FlakyProvider(failures=1)
    harness = build_service(resolver=FixedResolver(provider), max_retries=0)

    failed = await harness.service.generate(mixed_report)
    succeeded = await harness.service.generate(mixed_report)

    assert failed.status is AIStatus.FAILED
    assert succeeded.status is AIStatus.COMPLETED
    assert provider.calls == 2
    assert len(harness.service.cache) == 1


async def test_success_is_cached_per_report(mixed_report, no_risk_report) -> None:
    provider = CountingProvider()
    harness = build_service(resolver=FixedResolver(provider))

    await harness.service.generate(mixed_report)
    await harness.service.generate(no_risk_report)
    await harness.service.generate(mixed_report)

    assert len(provider.calls) == 2
    assert len(harness.service.cache) == 2
    assert harness.service.latest_advice(mixed_report) is not None
    assert harness.service.latest_advice(no_risk_report) is not None
