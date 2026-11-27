"""Scan pipeline: full flow, degradation, failures, cancellation, resources."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from app.application.orchestration.pipeline import (
    DefaultScanPipeline,
    applicability_for,
)
from app.application.orchestration.runtime import ScanLimits
from app.core.errors import AppError, ErrorCode
from app.domain.enums import (
    CoverageStatus,
    EngineStatus,
    ProjectKind,
    RiskCategory,
    ScanEventType,
    ScanStatus,
    TechnologyKind,
)
from app.domain.models.scanning import ScanCancelledError
from app.domain.models.technology import DetectedProject, Technology, TechnologyProfile
from app.domain.ports.support import ScanPipeline
from tests.factories.builders import (
    FIXED_TIME,
    make_finding,
    make_technology_profile,
)
from tests.fakes.fakes import FakeReportStore
from tests.unit.orchestration.support import (
    FakeAIAdvisor,
    FakeSnapshotAccess,
    GatedScanner,
    StoreBackedReportCache,
    build_bundle,
    make_partial_result,
    make_scanner_results,
    seed_queued_task,
    wait_for_status,
    wait_until,
)


class _FailingCache(StoreBackedReportCache):
    def store(self, key, report_id) -> None:
        raise RuntimeError("cache backend unavailable")


class _FailingReleaseAccess(FakeSnapshotAccess):
    def release(self, snapshot) -> None:
        super().release(snapshot)
        raise RuntimeError("snapshot workspace is busy")


def _pipeline(bundle) -> DefaultScanPipeline:
    return bundle.pipeline


@pytest.mark.unit
def test_default_pipeline_implements_the_frozen_port(settings) -> None:
    bundle = build_bundle(settings=settings)
    assert isinstance(bundle.pipeline, ScanPipeline)


@pytest.mark.unit
async def test_full_pipeline_completes_and_persists_report(settings) -> None:
    finding = make_finding(rule_id="SEC-001", category=RiskCategory.SECURITY)
    results = make_scanner_results(findings={RiskCategory.SECURITY: (finding,)})
    bundle = build_bundle(settings=settings, scanners=_scanners(results))
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task is not None
    assert task.status is ScanStatus.COMPLETED
    assert task.progress == 100
    assert task.report_id is not None
    assert task.started_at is not None and task.finished_at is not None
    assert task.error_code is None

    report = bundle.report_store.get(task.report_id)
    assert report is not None
    assert report.task_id == task_id
    assert report.coverage.status is CoverageStatus.COMPLETE
    assert report.score.final_score is not None
    assert [item.fingerprint for item in report.findings] == [finding.fingerprint]
    assert report.risk_summary.total_findings == 1
    assert len(report.rule_results) == len(results)
    assert report.technologies
    assert report.projects
    assert report.scan_config_hash
    # A complete report becomes the cache pointer.
    assert bundle.cache.keys, "complete reports must be cached"
    # The workspace is released exactly once.
    assert len(bundle.snapshot_access.released) == 1


@pytest.mark.unit
async def test_cache_write_failure_does_not_fail_a_persisted_report(settings) -> None:
    reports = FakeReportStore()
    bundle = build_bundle(
        settings=settings,
        report_store=reports,
        cache=_FailingCache(reports),
    )
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.COMPLETED
    assert task.report_id is not None
    assert reports.get(task.report_id) is not None


@pytest.mark.unit
async def test_snapshot_release_failure_does_not_rewrite_the_outcome(settings) -> None:
    bundle = build_bundle(
        settings=settings,
        snapshot_access=_FailingReleaseAccess(),
    )
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.COMPLETED
    assert task.report_id is not None
    assert bundle.report_store.get(task.report_id) is not None


@pytest.mark.unit
async def test_status_history_is_monotonic_and_ordered(settings) -> None:
    bundle = build_bundle(settings=settings)
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    distinct = []
    for status in bundle.task_store.stages:
        if not distinct or distinct[-1] is not status:
            distinct.append(status)
    assert distinct == [
        ScanStatus.QUEUED,
        ScanStatus.FETCHING,
        ScanStatus.INDEXING,
        ScanStatus.SCANNING,
        ScanStatus.SCORING,
        ScanStatus.GENERATING_REPORT,
        ScanStatus.COMPLETED,
    ]
    progress = [value for _, value in bundle.task_store.history]
    assert progress == sorted(progress), "progress must never move backwards"


@pytest.mark.unit
async def test_partial_scan_when_a_scanner_degrades(settings) -> None:
    results = make_scanner_results(
        (RiskCategory.COMPLETENESS, RiskCategory.PLATFORM, RiskCategory.SECURITY)
    )
    partial = make_partial_result(RiskCategory.PORTABILITY, eligible_files=3)
    scanners = [*_scanners(results), _gated(partial)]
    bundle = build_bundle(settings=settings, scanners=scanners)
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.PARTIAL
    assert task.progress == 100
    report = bundle.report_store.get(task.report_id)
    assert report.coverage.status is CoverageStatus.PARTIAL
    assert report.score.provisional is True
    assert report.score.final_score is None
    assert bundle.cache.keys == {}, "partial reports must never enter the cache"
    assert "ENGINE_UNAVAILABLE" in report.coverage.skipped_reasons


@pytest.mark.unit
async def test_scanner_exception_degrades_instead_of_failing_the_scan(settings) -> None:
    results = make_scanner_results(
        (RiskCategory.COMPLETENESS, RiskCategory.PLATFORM, RiskCategory.PORTABILITY)
    )
    exploding = make_scanner_results((RiskCategory.SECURITY,))[RiskCategory.SECURITY]
    scanners = [
        *_scanners(results),
        _gated(exploding, raise_error=RuntimeError("scanner exploded")),
    ]
    bundle = build_bundle(settings=settings, scanners=scanners)
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.PARTIAL
    report = bundle.report_store.get(task.report_id)
    assert report.coverage.status is CoverageStatus.PARTIAL
    # The exploding scanner is reported as a failed engine, not silently skipped.
    assert report.coverage.engine_statuses["security-scanner"] is EngineStatus.FAILED
    assert any("security-scanner" in limitation for limitation in report.coverage.limitations)


@pytest.mark.unit
async def test_all_scanners_failing_is_a_task_failure(settings) -> None:
    results = make_scanner_results()
    scanners = [_gated(result, raise_error=RuntimeError("boom")) for result in results.values()]
    bundle = build_bundle(settings=settings, scanners=scanners)
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.FAILED
    assert task.error_code == ErrorCode.SCANNER_EXECUTION_FAILED.value
    assert task.report_id is None
    assert bundle.report_store.reports == {}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [
        ("get_metadata", ErrorCode.REPOSITORY_NOT_FOUND),
        ("resolve_commit", ErrorCode.REPOSITORY_NOT_FOUND),
        ("fetch_snapshot", ErrorCode.SNAPSHOT_DOWNLOAD_FAILED),
    ],
)
async def test_provider_failures_fail_the_task(settings, fail_on, expected) -> None:
    bundle = build_bundle(settings=settings)
    bundle.provider.fail_on = fail_on
    bundle.provider.error = AppError(expected)
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.FAILED
    assert task.error_code == expected.value
    assert task.report_id is None
    assert bundle.report_store.reports == {}
    if fail_on == "fetch_snapshot":
        assert bundle.snapshot_access.released == []


@pytest.mark.unit
async def test_empty_repository_is_reported_and_released(settings) -> None:
    from app.domain.enums import ExcludedReason
    from tests.factories.builders import make_file_entry, make_inventory

    empty = make_inventory(
        files=(
            make_file_entry(
                "assets/logo.png",
                extension=".png",
                is_text=False,
                eligible=False,
                excluded_reason=ExcludedReason.BINARY,
            ),
        )
    )
    bundle = build_bundle(settings=settings, inventory=empty)
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.FAILED
    assert task.error_code == ErrorCode.REPOSITORY_EMPTY.value
    assert len(bundle.snapshot_access.released) == 1


@pytest.mark.unit
async def test_private_repository_is_rejected(settings) -> None:
    bundle = build_bundle(settings=settings)
    bundle.provider.metadata = bundle.provider.metadata.model_copy(update={"is_private": True})
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.FAILED
    assert task.error_code == ErrorCode.REPOSITORY_NOT_FOUND.value


@pytest.mark.unit
async def test_release_happens_after_scanners_and_before_terminal_state(settings) -> None:
    timeline: list[str] = []
    bundle = build_bundle(settings=settings)
    task_id = seed_queued_task(bundle)
    # Share the bundle timeline between the scanner, the loader and the store.
    for scanner in bundle.scanners:
        scanner.timeline = timeline
    bundle.snapshot_access.timeline = timeline
    bundle.inventory_loader.timeline = timeline
    bundle.task_store.timeline = timeline

    await _pipeline(bundle).run(task_id)

    scans = [index for index, item in enumerate(timeline) if item.startswith("scan:")]
    release = timeline.index("release")
    terminal = timeline.index(f"task:{ScanStatus.COMPLETED.value}")
    assert scans, "scanners must have run"
    assert max(scans) < release < terminal


@pytest.mark.unit
async def test_pipeline_without_submission_context_fails_softly(settings) -> None:
    bundle = build_bundle(settings=settings)
    repository = bundle.repository_store.upsert(bundle.provider.metadata)
    from uuid import uuid4

    from app.domain.models.task import ScanTask

    task = ScanTask(
        id=uuid4(),
        repository_id=repository.id,
        status=ScanStatus.QUEUED,
        progress=0,
        created_at=FIXED_TIME,
    )
    bundle.task_store.create(task)

    await _pipeline(bundle).run(task.id)

    stored = bundle.task_store.get(task.id)
    assert stored.status is ScanStatus.FAILED
    assert stored.error_code == ErrorCode.SCAN_INTERRUPTED.value


@pytest.mark.unit
async def test_terminal_task_is_not_reprocessed(settings) -> None:
    bundle = build_bundle(settings=settings)
    task_id = seed_queued_task(bundle)
    await _pipeline(bundle).run(task_id)
    calls_before = sum(scanner.calls for scanner in bundle.scanners)

    await _pipeline(bundle).run(task_id)

    assert sum(scanner.calls for scanner in bundle.scanners) == calls_before


@pytest.mark.unit
async def test_late_stage_write_cannot_resurrect_a_terminal_task(settings) -> None:
    """Terminal states are irreversible even with a stale in-memory task.

    A cancellation (or shutdown abandon) that lands while the pipeline still
    holds an older QUEUED copy must win: the next stage write re-reads the row
    and aborts instead of overwriting CANCELLED with FETCHING.
    """
    bundle = build_bundle(settings=settings)
    task_id = seed_queued_task(bundle)
    stale = bundle.task_store.get(task_id)
    assert stale is not None

    assert await _pipeline(bundle).abandon(task_id, reason="cancelled before start") is True

    with pytest.raises(ScanCancelledError):
        await _pipeline(bundle)._advance(stale, ScanStatus.FETCHING)

    stored = bundle.task_store.get(task_id)
    assert stored.status is ScanStatus.CANCELLED
    assert stored.report_id is None


@pytest.mark.unit
async def test_cancellation_terminates_state_but_keeps_resources_until_thread_ends(
    settings,
) -> None:
    """State, execution and resource release are three different moments."""
    gate = threading.Event()
    entered = threading.Event()
    results = make_scanner_results()
    scanners = _scanners(results)
    scanners[0] = _gated(results[RiskCategory.COMPLETENESS], gate=gate, on_enter=entered.set)
    bundle = build_bundle(settings=settings, scanners=scanners)
    task_id = seed_queued_task(bundle)

    runner = asyncio.create_task(_pipeline(bundle).run(task_id))
    await wait_until(entered.is_set, message="scanner never started")

    assert await _pipeline(bundle).cancel(task_id) is True
    # 1. The external task state terminates immediately.
    await wait_for_status(bundle.task_store, task_id, {ScanStatus.CANCELLED})
    # 2. The scanner thread is still inside scan(): it still owns the snapshot
    #    and the worker slot is not handed to the next task yet.
    await asyncio.sleep(0)
    assert not runner.done()
    assert bundle.snapshot_access.released == []

    gate.set()
    await asyncio.wait_for(runner, timeout=5)
    # 3. Resources are released only after that thread returned.
    await wait_until(
        lambda: len(bundle.snapshot_access.released) == 1,
        message="snapshot was never released",
    )
    task = bundle.task_store.get(task_id)
    assert task.report_id is None
    assert bundle.report_store.reports == {}


@pytest.mark.unit
async def test_deadline_exceeded_fails_the_task_with_scan_timeout(settings) -> None:
    results = make_scanner_results()
    scanners = _scanners(results)
    scanners[0] = _gated(results[RiskCategory.COMPLETENESS], delay_seconds=1.2)
    bundle = build_bundle(
        settings=settings,
        scanners=scanners,
        limits=ScanLimits(
            timeout_seconds=1,
            max_concurrent=1,
            max_queued=1,
            heartbeat_seconds=0.05,
            shutdown_grace_seconds=1.0,
        ),
    )
    task_id = seed_queued_task(bundle)

    started = time.monotonic()
    await _pipeline(bundle).run(task_id)
    elapsed = time.monotonic() - started

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.FAILED
    assert task.error_code == ErrorCode.SCAN_TIMEOUT.value
    # The slow scanner is not abandoned: the pipeline waited for the thread.
    assert elapsed >= 1.2
    assert len(bundle.snapshot_access.released) == 1


@pytest.mark.unit
async def test_documentation_only_repository_disables_platform_dimensions(settings) -> None:
    docs_profile = make_technology_profile(is_documentation_only=True)
    bundle = build_bundle(settings=settings)
    bundle.technology_detector.profile = docs_profile
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    score_input = bundle.score_engine.inputs[-1]
    assert score_input.applicability[RiskCategory.COMPLETENESS] is True
    assert score_input.applicability[RiskCategory.SECURITY] is True
    assert score_input.applicability[RiskCategory.PLATFORM] is False
    assert score_input.applicability[RiskCategory.PORTABILITY] is False


@pytest.mark.unit
def test_applicability_rules() -> None:
    application = make_technology_profile()
    assert applicability_for(application) == dict.fromkeys(RiskCategory, True)

    docs = TechnologyProfile(
        projects=(
            DetectedProject(
                name="docs",
                root_path="",
                kind=ProjectKind.DOCUMENTATION,
                languages=("Markdown",),
                technologies=(Technology(name="Markdown", kind=TechnologyKind.OTHER),),
            ),
        ),
        primary_language="Markdown",
        is_documentation_only=True,
        has_known_technology=False,
        detected_at=FIXED_TIME,
    )
    applicability = applicability_for(docs)
    assert applicability[RiskCategory.PLATFORM] is False
    assert applicability[RiskCategory.PORTABILITY] is False


@pytest.mark.unit
async def test_events_end_with_a_terminal_frame_carrying_report_id(settings) -> None:
    results = make_scanner_results()
    bundle = build_bundle(settings=settings, scanners=_scanners(results))
    task_id = seed_queued_task(bundle)
    subscription = bundle.events.subscribe(task_id)

    await _pipeline(bundle).run(task_id)

    events = []
    while (event := subscription.pop()) is not None:
        events.append(event)
    assert events[0].event is ScanEventType.STARTED
    assert events[-1].event is ScanEventType.COMPLETED
    assert events[-1].report_id == bundle.task_store.get(task_id).report_id
    assert [event.sequence for event in events] == list(range(1, len(events) + 1))
    assert all(event.task_id == task_id for event in events)


@pytest.mark.unit
async def test_cancelled_task_emits_cancelled_event(settings) -> None:
    gate = threading.Event()
    entered = threading.Event()
    results = make_scanner_results()
    scanners = _scanners(results)
    scanners[0] = _gated(results[RiskCategory.COMPLETENESS], gate=gate, on_enter=entered.set)
    bundle = build_bundle(settings=settings, scanners=scanners)
    task_id = seed_queued_task(bundle)
    subscription = bundle.events.subscribe(task_id)

    runner = asyncio.create_task(_pipeline(bundle).run(task_id))
    await wait_until(entered.is_set)
    await _pipeline(bundle).cancel(task_id)
    gate.set()
    await asyncio.wait_for(runner, timeout=5)

    events = []
    while (event := subscription.pop()) is not None:
        events.append(event)
    assert events[-1].event is ScanEventType.CANCELLED
    assert events[-1].status is ScanStatus.CANCELLED


@pytest.mark.unit
async def test_ai_advisor_is_never_part_of_the_pipeline(settings) -> None:
    advisor = FakeAIAdvisor(error=RuntimeError("AI is down"))
    bundle = build_bundle(settings=settings, advisor=advisor)
    task_id = seed_queued_task(bundle)

    await _pipeline(bundle).run(task_id)

    assert advisor.calls == []
    assert bundle.task_store.get(task_id).status is ScanStatus.COMPLETED


def _scanners(results) -> list:
    return [_gated(result) for result in results.values()]


def _gated(result, **kwargs):
    return GatedScanner(result, **kwargs)
