"""Bounded task executor: concurrency, queue limits, shutdown."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app.application.orchestration.runtime import ScanLimits
from app.application.orchestration.task_executor import ScanQueueFullError, TaskExecutor
from app.core.errors import AppError, ErrorCode
from tests.unit.orchestration.support import wait_until


class RecordingPipeline:
    """``ScanPipeline`` double with an optional gate."""

    def __init__(self, gate: asyncio.Event | None = None) -> None:
        self.started: list[uuid.UUID] = []
        self.finished: list[uuid.UUID] = []
        self.cancelled: list[uuid.UUID] = []
        self.gate = gate
        self.peak = 0
        self._running = 0

    async def run(self, task_id: uuid.UUID) -> None:
        self.started.append(task_id)
        self._running += 1
        self.peak = max(self.peak, self._running)
        try:
            if self.gate is not None:
                await self.gate.wait()
            self.finished.append(task_id)
        finally:
            self._running -= 1

    async def cancel(self, task_id: uuid.UUID) -> bool:
        self.cancelled.append(task_id)
        return True


def _limits(**overrides: object) -> ScanLimits:
    defaults: dict[str, object] = {
        "timeout_seconds": 10,
        "max_concurrent": 2,
        "max_queued": 4,
        "shutdown_grace_seconds": 0.05,
    }
    defaults.update(overrides)
    return ScanLimits(**defaults)  # type: ignore[arg-type]


@pytest.mark.unit
async def test_executor_runs_every_submitted_task() -> None:
    pipeline = RecordingPipeline()
    executor = TaskExecutor(pipeline=pipeline, limits=_limits())
    await executor.start()
    try:
        task_ids = [uuid.uuid4() for _ in range(4)]
        for task_id in task_ids:
            executor.submit(task_id)
        await wait_until(lambda: len(pipeline.finished) == 4, message="tasks did not finish")
        assert sorted(pipeline.finished) == sorted(task_ids)
    finally:
        await executor.stop()


@pytest.mark.unit
async def test_executor_respects_max_concurrency() -> None:
    gate = asyncio.Event()
    pipeline = RecordingPipeline(gate)
    executor = TaskExecutor(pipeline=pipeline, limits=_limits(max_concurrent=2, max_queued=8))
    await executor.start()
    try:
        for _ in range(6):
            executor.submit(uuid.uuid4())
        await wait_until(lambda: len(pipeline.started) == 2)
        assert executor.running == 2
        assert executor.queued == 4
        gate.set()
        await wait_until(lambda: len(pipeline.finished) == 6)
        assert pipeline.peak == 2
    finally:
        await executor.stop()


@pytest.mark.unit
async def test_submit_rejects_when_queue_is_full() -> None:
    gate = asyncio.Event()
    pipeline = RecordingPipeline(gate)
    executor = TaskExecutor(pipeline=pipeline, limits=_limits(max_concurrent=1, max_queued=1))
    await executor.start()
    try:
        executor.submit(uuid.uuid4())
        await wait_until(lambda: len(pipeline.started) == 1)
        executor.submit(uuid.uuid4())
        assert not executor.can_accept()
        with pytest.raises(ScanQueueFullError) as excinfo:
            executor.submit(uuid.uuid4())
        assert excinfo.value.code is ErrorCode.SCAN_QUEUE_FULL
        assert excinfo.value.http_status == 429
        gate.set()
    finally:
        await executor.stop()


@pytest.mark.unit
async def test_executor_is_not_accepting_before_start_or_after_stop() -> None:
    executor = TaskExecutor(pipeline=RecordingPipeline(), limits=_limits())
    assert not executor.can_accept()
    with pytest.raises(AppError) as excinfo:
        executor.submit(uuid.uuid4())
    assert excinfo.value.code is ErrorCode.SCAN_INTERRUPTED

    await executor.start()
    assert executor.can_accept()
    await executor.stop()
    assert not executor.can_accept()


@pytest.mark.unit
async def test_stop_cancels_running_work_and_drains_pending() -> None:
    gate = asyncio.Event()
    pipeline = RecordingPipeline(gate)
    executor = TaskExecutor(pipeline=pipeline, limits=_limits(max_concurrent=1, max_queued=2))
    await executor.start()
    executor.submit(uuid.uuid4())
    await wait_until(lambda: len(pipeline.started) == 1)
    pending = [uuid.uuid4(), uuid.uuid4()]
    for task_id in pending:
        executor.submit(task_id)

    await executor.stop()
    # The running task was cancelled before finishing; waiting tasks are handed
    # back so the orchestrator can terminate their persisted state.
    assert pipeline.finished == []
    assert executor.drain_pending() == tuple(pending)
    assert not executor.is_accepting


@pytest.mark.unit
async def test_drain_pending_returns_queued_ids() -> None:
    gate = asyncio.Event()
    pipeline = RecordingPipeline(gate)
    executor = TaskExecutor(pipeline=pipeline, limits=_limits(max_concurrent=1, max_queued=3))
    await executor.start()
    try:
        executor.submit(uuid.uuid4())
        await wait_until(lambda: len(pipeline.started) == 1)
        queued = [uuid.uuid4(), uuid.uuid4()]
        for task_id in queued:
            executor.submit(task_id)
        assert executor.drain_pending() == tuple(queued)
        assert executor.queued == 0
    finally:
        gate.set()
        await executor.stop()
