"""Orchestrator: admission, cache reuse, merging, recovery and shutdown."""

from __future__ import annotations

import asyncio
import threading
import uuid

import pytest

from app.application.orchestration.runtime import ScanLimits
from app.application.orchestration.task_executor import ScanQueueFullError
from app.core.errors import AppError, ErrorCode
from app.domain.enums import ScanStatus
from tests.factories.builders import COMMIT_SHA, make_scan_task
from tests.unit.orchestration.support import (
    GatedScanner,
    IncrementingProvider,
    build_bundle,
    make_scanner_results,
    wait_for_status,
    wait_until,
)

REPOSITORY_URL = "https://github.com/acme/demo-service"


def _gated_scanners(results, **kwargs):
    return [GatedScanner(result, **kwargs) for result in results.values()]


@pytest.mark.unit
async def test_submit_creates_a_queued_task_and_completes_it(settings) -> None:
    bundle = build_bundle(settings=settings)
    await bundle.stack.start()
    try:
        accepted = await bundle.orchestrator.submit(REPOSITORY_URL)
        assert accepted.task.status is ScanStatus.QUEUED
        assert accepted.task.progress == 0
        assert accepted.task.commit_sha == COMMIT_SHA
        assert accepted.merged is False
        assert accepted.cache_hit is False

        task = await wait_for_status(
            bundle.task_store, accepted.task.id, {ScanStatus.COMPLETED, ScanStatus.FAILED}
        )
        assert task.status is ScanStatus.COMPLETED
        assert task.report_id is not None
    finally:
        await bundle.stack.stop()


@pytest.mark.unit
async def test_submit_requires_a_started_orchestrator(settings) -> None:
    bundle = build_bundle(settings=settings)
    with pytest.raises(AppError) as excinfo:
        await bundle.orchestrator.submit(REPOSITORY_URL)
    assert excinfo.value.code is ErrorCode.SCAN_INTERRUPTED


@pytest.mark.unit
async def test_cache_hit_reuses_the_report_without_scanning(settings) -> None:
    bundle = build_bundle(settings=settings)
    await bundle.stack.start()
    try:
        first = await bundle.orchestrator.submit(REPOSITORY_URL)
        first_task = await wait_for_status(bundle.task_store, first.task.id, {ScanStatus.COMPLETED})
        scanner_calls = sum(scanner.calls for scanner in bundle.scanners)

        second = await bundle.orchestrator.submit(REPOSITORY_URL)

        assert second.task.id != first.task.id
        assert second.cache_hit is True
        assert second.task.cache_hit is True
        assert second.task.status is ScanStatus.COMPLETED
        assert second.task.progress == 100
        assert second.task.report_id == first_task.report_id
        assert sum(scanner.calls for scanner in bundle.scanners) == scanner_calls
        assert len(bundle.report_store.reports) == 1
    finally:
        await bundle.stack.stop()


@pytest.mark.unit
async def test_force_rescan_bypasses_the_cache_and_stores_a_new_pointer(settings) -> None:
    bundle = build_bundle(settings=settings)
    await bundle.stack.start()
    try:
        first = await bundle.orchestrator.submit(REPOSITORY_URL)
        first_task = await wait_for_status(bundle.task_store, first.task.id, {ScanStatus.COMPLETED})
        key = next(iter(bundle.cache.keys))

        forced = await bundle.orchestrator.submit(REPOSITORY_URL, force_rescan=True)
        assert forced.cache_hit is False
        forced_task = await wait_for_status(
            bundle.task_store, forced.task.id, {ScanStatus.COMPLETED}
        )

        assert forced_task.report_id != first_task.report_id
        assert len(bundle.report_store.reports) == 2
        assert bundle.cache.keys[key] == forced_task.report_id
        # The old report is immutable and still queryable.
        assert bundle.report_store.get(first_task.report_id) is not None
    finally:
        await bundle.stack.stop()


@pytest.mark.unit
async def test_concurrent_submissions_of_the_same_commit_are_merged(settings) -> None:
    gate = threading.Event()
    entered = threading.Event()
    bundle = build_bundle(
        settings=settings,
        scanners=_gated_scanners(make_scanner_results(), gate=gate, on_enter=entered.set),
    )
    await bundle.stack.start()
    try:
        first = await bundle.orchestrator.submit(REPOSITORY_URL)
        await wait_until(entered.is_set, message="scan never reached the scanner")

        second = await bundle.orchestrator.submit(REPOSITORY_URL)
        third = await bundle.orchestrator.submit(REPOSITORY_URL, force_rescan=True)

        assert second.merged is True
        assert second.task.id == first.task.id
        assert third.task.id == first.task.id
        assert len(bundle.task_store.items) == 1
        assert sum(scanner.calls for scanner in bundle.scanners) == 1

        gate.set()
        task = await wait_for_status(bundle.task_store, first.task.id, {ScanStatus.COMPLETED})
        assert task.report_id is not None
        assert len(bundle.report_store.reports) == 1
    finally:
        gate.set()
        await bundle.stack.stop()


@pytest.mark.unit
async def test_different_commits_scan_independently(settings) -> None:
    bundle = build_bundle(settings=settings, provider=IncrementingProvider())
    await bundle.stack.start()
    try:
        first = await bundle.orchestrator.submit(REPOSITORY_URL)
        second = await bundle.orchestrator.submit(REPOSITORY_URL)

        assert second.merged is False
        assert second.task.id != first.task.id
        assert second.task.commit_sha != first.task.commit_sha
        await wait_for_status(bundle.task_store, first.task.id, {ScanStatus.COMPLETED})
        await wait_for_status(bundle.task_store, second.task.id, {ScanStatus.COMPLETED})
        assert len(bundle.report_store.reports) == 2
    finally:
        await bundle.stack.stop()


@pytest.mark.unit
async def test_queue_full_rejects_without_creating_a_task(settings) -> None:
    gate = threading.Event()
    entered = threading.Event()
    bundle = build_bundle(
        settings=settings,
        provider=IncrementingProvider(),
        scanners=_gated_scanners(make_scanner_results(), gate=gate, on_enter=entered.set),
        limits=ScanLimits(
            timeout_seconds=30,
            max_concurrent=1,
            max_queued=1,
            heartbeat_seconds=0.05,
            shutdown_grace_seconds=1.0,
        ),
    )
    await bundle.stack.start()
    try:
        first = await bundle.orchestrator.submit(REPOSITORY_URL)
        await wait_until(entered.is_set)
        second = await bundle.orchestrator.submit(REPOSITORY_URL)
        assert second.task.id != first.task.id

        with pytest.raises(ScanQueueFullError) as excinfo:
            await bundle.orchestrator.submit(REPOSITORY_URL, force_rescan=True)
        assert excinfo.value.code is ErrorCode.SCAN_QUEUE_FULL
        assert excinfo.value.http_status == 429
        assert len(bundle.task_store.items) == 2
    finally:
        gate.set()
        await bundle.stack.stop()


@pytest.mark.unit
async def test_private_repository_is_not_admitted(settings) -> None:
    bundle = build_bundle(settings=settings)
    bundle.provider.metadata = bundle.provider.metadata.model_copy(update={"is_private": True})
    await bundle.stack.start()
    try:
        with pytest.raises(AppError) as excinfo:
            await bundle.orchestrator.submit(REPOSITORY_URL)
        assert excinfo.value.code is ErrorCode.REPOSITORY_NOT_FOUND
        assert bundle.task_store.items == {}
    finally:
        await bundle.stack.stop()


@pytest.mark.unit
async def test_startup_marks_leftover_tasks_as_interrupted(settings) -> None:
    bundle = build_bundle(settings=settings)
    repository = bundle.repository_store.upsert(bundle.provider.metadata)
    stale_running = make_scan_task(
        repository_id=repository.id,
        status=ScanStatus.SCANNING,
        task_id=uuid.uuid4(),
    )
    stale_queued = make_scan_task(
        repository_id=repository.id,
        status=ScanStatus.QUEUED,
        task_id=uuid.uuid4(),
    )
    bundle.task_store.create(stale_running)
    bundle.task_store.create(stale_queued)

    report = await bundle.stack.start()
    try:
        assert report.interrupted_tasks == 2
        for task in (stale_running, stale_queued):
            stored = bundle.task_store.get(task.id)
            assert stored.status is ScanStatus.FAILED
            assert stored.error_code == ErrorCode.SCAN_INTERRUPTED.value
            assert stored.report_id is None
            assert stored.finished_at is not None
    finally:
        await bundle.stack.stop()


@pytest.mark.unit
async def test_shutdown_cancels_running_and_queued_tasks(settings) -> None:
    entered = threading.Event()
    bundle = build_bundle(
        settings=settings,
        provider=IncrementingProvider(),
        scanners=_gated_scanners(
            make_scanner_results(),
            gate=threading.Event(),  # never released
            on_enter=entered.set,
            wait_timeout=0.3,
        ),
        limits=ScanLimits(
            timeout_seconds=30,
            max_concurrent=1,
            max_queued=2,
            heartbeat_seconds=0.05,
            shutdown_grace_seconds=2.0,
        ),
    )
    await bundle.stack.start()
    first = await bundle.orchestrator.submit(REPOSITORY_URL)
    await wait_until(entered.is_set)
    second = await bundle.orchestrator.submit(REPOSITORY_URL)

    await bundle.stack.stop()

    running = bundle.task_store.get(first.task.id)
    queued = bundle.task_store.get(second.task.id)
    assert running.status is ScanStatus.CANCELLED
    assert queued.status is ScanStatus.CANCELLED
    assert running.report_id is None
    assert queued.report_id is None
    # The scanner thread outlived the shutdown request, so the workspace is
    # released only when that thread returns.
    await wait_until(
        lambda: len(bundle.snapshot_access.released) == 1,
        message="deferred snapshot release never happened",
    )


class _BlockingMetadataProvider(IncrementingProvider):
    """Stalls admission right before the critical section."""

    def __init__(self) -> None:
        super().__init__()
        self.entered = asyncio.Event()
        self.gate = asyncio.Event()

    async def get_metadata(self, ref):
        self.entered.set()
        await self.gate.wait()
        return self.metadata


@pytest.mark.unit
async def test_shutdown_race_never_leaves_a_queued_zombie(settings) -> None:
    """A submission that loses the race against ``stop`` must not create a row."""
    provider = _BlockingMetadataProvider()
    bundle = build_bundle(settings=settings, provider=provider)
    await bundle.stack.start()

    submission = asyncio.create_task(bundle.orchestrator.submit(REPOSITORY_URL))
    await asyncio.wait_for(provider.entered.wait(), timeout=5)

    stopping = asyncio.create_task(bundle.stack.stop())
    # The executor stops accepting as soon as stop() is scheduled; releasing the
    # admission gate afterwards forces the "accepted but queued too late" race.
    await wait_until(lambda: not bundle.executor.is_accepting)
    provider.gate.set()

    with pytest.raises(AppError) as excinfo:
        await asyncio.wait_for(submission, timeout=5)
    assert excinfo.value.code is ErrorCode.SCAN_INTERRUPTED
    await asyncio.wait_for(stopping, timeout=10)
    assert bundle.task_store.items == {}, "rejected submissions must not leave a task row"


@pytest.mark.unit
async def test_cancel_running_task_is_cooperative(settings) -> None:
    gate = threading.Event()
    entered = threading.Event()
    bundle = build_bundle(
        settings=settings,
        scanners=_gated_scanners(
            make_scanner_results(), gate=gate, on_enter=entered.set, wait_timeout=5.0
        ),
    )
    await bundle.stack.start()
    try:
        accepted = await bundle.orchestrator.submit(REPOSITORY_URL)
        await wait_until(entered.is_set)

        cancelled = await bundle.orchestrator.cancel(accepted.task.id)
        assert cancelled.is_active  # the worker thread is still inside the scanner
        gate.set()
        task = await wait_for_status(bundle.task_store, accepted.task.id, {ScanStatus.CANCELLED})
        assert task.error_code is None
        assert task.report_id is None
    finally:
        gate.set()
        await bundle.stack.stop()


@pytest.mark.unit
async def test_worker_slot_stays_held_while_a_cancelled_thread_runs(settings) -> None:
    gate = threading.Event()
    entered = threading.Event()
    bundle = build_bundle(
        settings=settings,
        provider=IncrementingProvider(),
        scanners=_gated_scanners(
            make_scanner_results(), gate=gate, on_enter=entered.set, wait_timeout=5.0
        ),
        limits=ScanLimits(
            timeout_seconds=30,
            max_concurrent=1,
            max_queued=2,
            heartbeat_seconds=0.05,
            shutdown_grace_seconds=1.0,
            abandon_grace_seconds=5.0,
        ),
    )
    await bundle.stack.start()
    try:
        first = await bundle.orchestrator.submit(REPOSITORY_URL)
        await wait_until(entered.is_set)
        second = await bundle.orchestrator.submit(REPOSITORY_URL)

        await bundle.orchestrator.cancel(first.task.id)
        await wait_for_status(bundle.task_store, first.task.id, {ScanStatus.CANCELLED})
        # The cancelled scan still owns its worker slot: the queued scan has not
        # been allowed to start and the snapshot is still on disk.
        assert bundle.task_store.get(second.task.id).status is ScanStatus.QUEUED
        assert bundle.snapshot_access.released == []

        gate.set()
        await wait_for_status(bundle.task_store, second.task.id, {ScanStatus.COMPLETED})
    finally:
        gate.set()
        await bundle.stack.stop()


@pytest.mark.unit
async def test_cancel_queued_task_is_immediate(settings) -> None:
    gate = threading.Event()
    entered = threading.Event()
    bundle = build_bundle(
        settings=settings,
        provider=IncrementingProvider(),
        scanners=_gated_scanners(make_scanner_results(), gate=gate, on_enter=entered.set),
        limits=ScanLimits(
            timeout_seconds=30,
            max_concurrent=1,
            max_queued=2,
            heartbeat_seconds=0.05,
            shutdown_grace_seconds=1.0,
        ),
    )
    await bundle.stack.start()
    try:
        await bundle.orchestrator.submit(REPOSITORY_URL)
        await wait_until(entered.is_set)
        queued = await bundle.orchestrator.submit(REPOSITORY_URL)

        cancelled = await bundle.orchestrator.cancel(queued.task.id)
        assert cancelled.status is ScanStatus.CANCELLED
        assert cancelled.finished_at is not None
    finally:
        gate.set()
        await bundle.stack.stop()


@pytest.mark.unit
async def test_cancel_terminal_task_is_rejected(settings) -> None:
    bundle = build_bundle(settings=settings)
    await bundle.stack.start()
    try:
        accepted = await bundle.orchestrator.submit(REPOSITORY_URL)
        await wait_for_status(bundle.task_store, accepted.task.id, {ScanStatus.COMPLETED})
        with pytest.raises(AppError) as excinfo:
            await bundle.orchestrator.cancel(accepted.task.id)
        assert excinfo.value.code is ErrorCode.SCAN_NOT_CANCELLABLE
        assert excinfo.value.http_status == 409
    finally:
        await bundle.stack.stop()


@pytest.mark.unit
async def test_unknown_task_lookup(settings) -> None:
    bundle = build_bundle(settings=settings)
    with pytest.raises(AppError) as excinfo:
        await bundle.orchestrator.get_task(uuid.uuid4())
    assert excinfo.value.code is ErrorCode.SCAN_NOT_FOUND
