"""End-to-end advisor flow: success, risk shapes, partial scans, failures, state."""

from __future__ import annotations

import asyncio

from app.application.ai import PromptBuilder
from app.domain.enums import AIMode, AIStatus, Severity
from tests.unit.ai.support import (
    CountingProvider,
    FixedResolver,
    FlakyProvider,
    GatedProvider,
    build_service,
)


async def test_success_advice_is_complete_and_grounded(mixed_report) -> None:
    harness = build_service()

    advice = await harness.service.generate(mixed_report)

    assert advice.status is AIStatus.COMPLETED
    assert advice.provider_mode is AIMode.mock
    assert advice.simulated is True
    assert advice.error_code is None
    assert advice.summary
    assert mixed_report.commit_sha[:12] in advice.summary
    assert advice.recommended_environment is not None
    assert advice.recommended_environment.package_manager == "pip"
    assert advice.remediation_plan
    assert advice.coding_prompt
    assert advice.referenced_finding_ids <= {f.id for f in mixed_report.findings}
    assert advice.referenced_finding_ids == {f.id for f in mixed_report.findings}

    allowed_files = {
        evidence.file_path
        for finding in mixed_report.findings
        for evidence in finding.evidence
        if evidence.file_path
    }
    for item in advice.remediation_plan:
        assert set(item.affected_files) <= allowed_files
        assert item.title and item.description

    priorities = [item.priority for item in advice.remediation_plan]
    assert priorities == sorted(priorities, key=lambda severity: list(Severity).index(severity))
    assert "Simulated advice" in " ".join(advice.limitations)
    assert "committed snapshot" in " ".join(advice.limitations)


async def test_no_risk_report_does_not_invent_findings(no_risk_report) -> None:
    harness = build_service()

    advice = await harness.service.generate(no_risk_report)

    assert advice.status is AIStatus.COMPLETED
    assert advice.referenced_finding_ids == frozenset()
    assert advice.remediation_plan == ()
    assert "no findings were reported" in advice.summary
    assert "100/100" in advice.summary
    assert advice.coding_prompt is None


async def test_high_risk_report_keeps_the_highest_priority(high_risk_report) -> None:
    harness = build_service()

    advice = await harness.service.generate(high_risk_report)

    assert advice.status is AIStatus.COMPLETED
    assert advice.remediation_plan
    assert advice.remediation_plan[0].priority is Severity.CRITICAL
    assert "59/100" in advice.summary
    assert "NOT_READY" in advice.summary
    assert advice.recommended_environment is not None


async def test_partial_report_communicates_the_coverage_limit(partial_report) -> None:
    harness = build_service()

    advice = await harness.service.generate(partial_report)

    assert advice.status is AIStatus.COMPLETED
    summary = advice.summary.lower()
    assert "provisional" in summary or "no official readiness score" in summary
    assert "partial" in summary
    limitations = " ".join(advice.limitations).lower()
    assert "partial" in limitations or "coverage" in limitations
    # The plan must not claim the results are exhaustive; it asks for a re-scan.
    titles = [item.title.lower() for item in advice.remediation_plan]
    assert any("coverage" in title for title in titles)
    assert "secure" not in summary
    assert len(advice.remediation_plan) <= 8


async def test_provider_failure_does_not_touch_the_report(mixed_report) -> None:
    harness = build_service(scenario="timeout")
    before = mixed_report.model_dump()

    advice = await harness.service.generate(mixed_report)

    assert advice.status is AIStatus.FAILED
    assert advice.error_code == "AI_PROVIDER_FAILED"
    assert advice.provider_mode is AIMode.mock
    assert advice.summary == ""
    assert advice.remediation_plan == ()
    assert mixed_report.model_dump() == before
    assert mixed_report.ai_status is AIStatus.NOT_REQUESTED


async def test_failure_is_persisted_once_and_never_cached(mixed_report) -> None:
    provider = FlakyProvider(failures=10)
    harness = build_service(resolver=FixedResolver(provider))

    first = await harness.service.generate(mixed_report)
    second = await harness.service.generate(mixed_report)

    assert first.status is second.status is AIStatus.FAILED
    assert provider.calls == 2
    assert len(harness.store.items) == 1
    assert len(harness.service.cache) == 0


async def test_repeated_request_reuses_the_generated_advice(mixed_report) -> None:
    provider = CountingProvider()
    harness = build_service(resolver=FixedResolver(provider))

    first = await harness.service.generate(mixed_report)
    second = await harness.service.generate(mixed_report)

    assert first.id == second.id
    assert len(provider.calls) == 1
    assert len(harness.store.items) == 1
    assert len(harness.service.cache) == 1


async def test_force_regenerate_calls_the_provider_again(mixed_report) -> None:
    provider = CountingProvider()
    harness = build_service(resolver=FixedResolver(provider))

    await harness.service.generate(mixed_report)
    regenerated = await harness.service.generate(mixed_report, force_regenerate=True)

    assert regenerated.status is AIStatus.COMPLETED
    assert len(provider.calls) == 2


async def test_concurrent_requests_are_serialised(mixed_report) -> None:
    provider = CountingProvider()
    harness = build_service(resolver=FixedResolver(provider))

    first, second = await asyncio.gather(
        harness.service.generate(mixed_report),
        harness.service.generate(mixed_report),
    )

    assert first.id == second.id
    assert len(provider.calls) == 1


async def test_retry_after_a_transient_provider_failure(mixed_report) -> None:
    provider = FlakyProvider(failures=1)
    harness = build_service(resolver=FixedResolver(provider), max_retries=1)

    advice = await harness.service.generate(mixed_report)

    assert advice.status is AIStatus.COMPLETED
    assert provider.calls == 2


async def test_status_transitions_stay_inside_the_frozen_enum(mixed_report) -> None:
    provider = GatedProvider()
    harness = build_service(resolver=FixedResolver(provider))

    assert harness.service.current_status(mixed_report) is AIStatus.NOT_REQUESTED

    task = asyncio.create_task(harness.service.generate(mixed_report))
    await asyncio.wait_for(provider.started.wait(), timeout=2.0)

    assert harness.service.is_generating(mixed_report.id) is True
    assert harness.service.current_status(mixed_report) is AIStatus.GENERATING

    provider.release.set()
    advice = await asyncio.wait_for(task, timeout=5.0)

    assert advice.status is AIStatus.COMPLETED
    assert harness.service.is_generating(mixed_report.id) is False
    assert harness.service.current_status(mixed_report) is AIStatus.COMPLETED


async def test_stored_advice_is_reused_after_a_process_restart(mixed_report) -> None:
    from app.infrastructure.llm import MOCK_MODEL_NAME

    first_harness = build_service()
    first = await first_harness.service.generate(mixed_report)

    provider = CountingProvider()
    second_harness = build_service(
        resolver=FixedResolver(provider, model=MOCK_MODEL_NAME), store=first_harness.store
    )
    second = await second_harness.service.generate(mixed_report)

    assert second.id == first.id
    assert provider.calls == []


async def test_prompt_version_is_recorded_on_the_advice(mixed_report) -> None:
    harness = build_service(prompt_version="1.0.0")

    advice = await harness.service.generate(mixed_report)

    assert advice.prompt_version == PromptBuilder().prompt_version


async def test_latest_advice_and_error_code_helper(mixed_report) -> None:
    from app.application.ai import advice_error_code

    harness = build_service(scenario="provider_error")
    advice = await harness.service.generate(mixed_report)

    stored = harness.service.latest_advice(mixed_report)
    assert stored is not None
    assert stored.id == advice.id
    assert advice_error_code(stored) is not None
    assert advice_error_code(stored).value == "AI_PROVIDER_FAILED"


async def test_failure_does_not_break_a_later_success(mixed_report) -> None:
    provider = FlakyProvider(failures=1)
    harness = build_service(resolver=FixedResolver(provider), max_retries=0)

    failed = await harness.service.generate(mixed_report)
    assert failed.status is AIStatus.FAILED

    recovered = await harness.service.generate(mixed_report)
    assert recovered.status is AIStatus.COMPLETED
    assert recovered.id != failed.id
    assert harness.service.current_status(mixed_report) is AIStatus.COMPLETED
