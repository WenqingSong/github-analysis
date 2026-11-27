"""Bounded in-process scan task executor.

Single Uvicorn worker, in-process ``asyncio.Queue``:

* exactly ``max_concurrent`` worker coroutines consume the queue;
* at most ``max_queued`` tasks may wait in the queue — a further submission is
  rejected with ``SCAN_QUEUE_FULL`` *before* a task row is created;
* every task runs in its own :class:`asyncio.Task` so that cancelling one scan
  never cancels the worker loop;
* shutdown stops intake, lets in-flight pipelines observe their cancellation
  token, and only then cancels the workers. A worker blocked inside a
  non-cooperative worker thread is reported, never silently reused.
"""

from __future__ import annotations

import asyncio
import logging
from uuid import UUID

from app.application.orchestration.runtime import ScanLimits
from app.core.errors import AppError, ErrorCode
from app.domain.ports.support import ScanPipeline

logger = logging.getLogger("repolens.orchestration.executor")


class ScanQueueFullError(AppError):
    """Raised when the waiting queue already holds ``max_queued`` tasks."""

    code = ErrorCode.SCAN_QUEUE_FULL


class TaskExecutor:
    """Fixed-size worker pool over a bounded queue of task ids."""

    def __init__(self, *, pipeline: ScanPipeline, limits: ScanLimits) -> None:
        self._pipeline = pipeline
        self._limits = limits
        self._queue: asyncio.Queue[UUID] = asyncio.Queue(maxsize=limits.max_queued)
        self._workers: list[asyncio.Task[None]] = []
        self._inflight: set[asyncio.Task[None]] = set()
        self._discarded: list[UUID] = []
        self._accepting = False
        self._stopping = False
        self._started = False

    # --- lifecycle --------------------------------------------------------
    async def start(self) -> None:
        if self._started:
            return
        self._accepting = True
        self._stopping = False
        self._workers = [
            asyncio.create_task(self._worker(index), name=f"scan-worker-{index}")
            for index in range(self._limits.max_concurrent)
        ]
        self._started = True

    async def stop(self) -> None:
        """Stop intake, drain in-flight work, then cancel the workers."""
        self._accepting = False
        self._stopping = True
        grace = self._limits.shutdown_grace_seconds
        if self._inflight:
            await asyncio.wait(set(self._inflight), timeout=grace)
        for worker in self._workers:
            worker.cancel()
        if self._workers:
            _, pending = await asyncio.wait(self._workers, timeout=max(grace, 1.0))
            if pending:
                logger.error(
                    "scan workers did not stop; worker threads are still running and keep "
                    "ownership of their snapshot until they return",
                    extra={"context": {"pending_workers": len(pending)}},
                )
        self._workers.clear()
        self._started = False

    # --- intake -----------------------------------------------------------
    @property
    def is_accepting(self) -> bool:
        return self._accepting and not self._stopping

    @property
    def queued(self) -> int:
        return self._queue.qsize()

    @property
    def running(self) -> int:
        return len(self._inflight)

    @property
    def inflight_tasks(self) -> tuple[asyncio.Task[None], ...]:
        return tuple(self._inflight)

    def can_accept(self) -> bool:
        if not self.is_accepting:
            return False
        return self._queue.qsize() < self._limits.max_queued

    def submit(self, task_id: UUID) -> None:
        """Queue ``task_id``; raises :class:`ScanQueueFullError` when saturated."""
        if not self.is_accepting:
            raise AppError(ErrorCode.SCAN_INTERRUPTED, "the scan executor is shutting down")
        try:
            self._queue.put_nowait(task_id)
        except asyncio.QueueFull as exc:
            raise ScanQueueFullError() from exc

    def drain_pending(self) -> tuple[UUID, ...]:
        """Return every task id that never started (queued or discarded)."""
        drained: list[UUID] = list(self._discarded)
        self._discarded.clear()
        while True:
            try:
                drained.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                return tuple(drained)
            else:
                self._queue.task_done()

    # --- worker -----------------------------------------------------------
    async def _worker(self, index: int) -> None:
        logger.debug("scan worker started", extra={"context": {"worker": index}})
        while True:
            task_id = await self._queue.get()
            try:
                if self._stopping:
                    # Hand the id back so the orchestrator can terminate it.
                    self._discarded.append(task_id)
                    continue
                await self._run_task(task_id)
            except asyncio.CancelledError:
                raise
            except Exception:  # pragma: no cover - pipeline.run never raises
                logger.exception(
                    "scan worker crashed",
                    extra={"context": {"worker": index, "task_id": str(task_id)}},
                )
            finally:
                self._queue.task_done()

    async def _run_task(self, task_id: UUID) -> None:
        run_task = asyncio.create_task(self._pipeline.run(task_id), name=f"scan:{task_id}")
        self._inflight.add(run_task)
        try:
            await run_task
        finally:
            self._inflight.discard(run_task)


__all__ = ["ScanQueueFullError", "TaskExecutor"]
