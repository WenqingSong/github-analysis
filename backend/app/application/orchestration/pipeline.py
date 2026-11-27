"""Default scan pipeline: the only place where domain ports are sequenced.

Stage order (CONTRACTS.md §11, BE-07 objective §5):

1. metadata + fixed commit resolution (the repository row already exists);
2. snapshot fetch;
3. file inventory + reader (snapshot workspace ownership starts here);
4. technology / sub-project detection;
5. four scanners through the :class:`ScannerEngine` and the shared
   :class:`RuleRegistry`;
6. coverage + risk aggregation (BE-05, never re-implemented here);
7. deterministic scoring (BE-05);
8. atomic report persistence + cache pointer update;
9. terminal task state (single writer: :meth:`_write_terminal`).

The AI module is *not* part of this path; a failing AI provider can never change
the report or the task outcome.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Protocol, TypeVar
from uuid import UUID, uuid4

from anyio import CancelScope

from app.application.orchestration.event_bus import EventBus, ScanEventPublisher
from app.application.orchestration.execution import ThreadTracker, call_sync
from app.application.orchestration.runtime import ScanLimits
from app.application.orchestration.scanner_engine import ScannerEngine
from app.application.orchestration.state_machine import (
    apply_update,
    ensure_transition,
    event_for_status,
    resolve_progress,
)
from app.core.errors import AppError, ErrorCode
from app.core.logging import redact_text
from app.core.versions import (
    ENGINE_VERSION,
    RULE_VERSION,
    SCAN_POLICY_VERSION,
    SCHEMA_VERSION,
    SCORING_VERSION,
)
from app.domain.enums import AIStatus, RiskCategory, ScanEventType, ScanStatus, TechnologyKind
from app.domain.models.aggregation import ScoreInput
from app.domain.models.report import Report
from app.domain.models.repository import CommitInfo, RepositoryMetadata, RepositoryRef
from app.domain.models.risk import Finding, RiskSummary
from app.domain.models.scanning import (
    CancellationToken,
    RuleConfig,
    RuleResult,
    ScanCancelledError,
    ScanContext,
    ScanDeadlineExceededError,
    ScanPolicy,
    compute_scan_config_hash,
)
from app.domain.models.scoring import ReadinessScore, ScanCoverage
from app.domain.models.snapshot import FileInventory, RepositorySnapshot
from app.domain.models.task import ScanTask
from app.domain.models.technology import Technology, TechnologyProfile
from app.domain.ports.files import SnapshotAccess
from app.domain.ports.persistence import ReportCache, ReportStore, RepositoryStore, ScanTaskStore
from app.domain.ports.repository import RepositoryProvider
from app.domain.ports.scanner import TechnologyDetector
from app.domain.ports.scoring import RiskAggregator, ScoreEngine
from app.domain.ports.support import Clock

logger = logging.getLogger("repolens.orchestration.pipeline")

T = TypeVar("T")

#: How often the pipeline checks whether a leaked scan thread has finished.
_DRAIN_POLL_SECONDS = 0.05
#: How often a leaked thread is reported while it still owns a worker slot.
_DRAIN_REPORT_INTERVAL_SECONDS = 5.0


def _consume_task_result(task: asyncio.Task[object]) -> None:
    """Swallow a detached stage's late exception (never an unobserved task)."""
    with contextlib.suppress(BaseException):
        task.exception()


class InventoryLoader(Protocol):
    """Builds the complete file index for a fetched snapshot.

    BE-02 owns archive extraction and indexing; the frozen ``SnapshotAccess``
    port does not expose an inventory method, so the adapter is injected
    explicitly during assembly (see ``ScanStack``).
    """

    def __call__(self, snapshot: RepositorySnapshot) -> FileInventory: ...


@dataclass(frozen=True, slots=True)
class ScanSubmission:
    """Accept-time context that cannot be persisted on ``ScanTask``.

    ``resolved_at_admission`` records the provenance of ``metadata``/``commit``:
    when the admission path fetched them for *this* submission the pipeline
    reuses them and performs no second GitHub call (BE-AUD-005). A submission
    built without that flag stays self-contained: the pipeline resolves both
    itself, which is what direct pipeline callers and the queue-replay path
    expect.
    """

    ref: RepositoryRef
    metadata: RepositoryMetadata
    commit: CommitInfo
    force_rescan: bool = False
    resolved_at_admission: bool = False


class SubmissionRegistry:
    """In-memory mapping ``task_id -> ScanSubmission``.

    Deliberately not persisted: there is no durable task queue, and startup
    marks every leftover active task ``FAILED``/``SCAN_INTERRUPTED``.
    """

    def __init__(self) -> None:
        self._items: dict[UUID, ScanSubmission] = {}

    def add(self, task_id: UUID, submission: ScanSubmission) -> None:
        self._items[task_id] = submission

    def take(self, task_id: UUID) -> ScanSubmission | None:
        return self._items.pop(task_id, None)

    def peek(self, task_id: UUID) -> ScanSubmission | None:
        return self._items.get(task_id)

    def discard(self, task_id: UUID) -> None:
        self._items.pop(task_id, None)

    def __len__(self) -> int:
        return len(self._items)


@dataclass(slots=True)
class ExecutionHandle:
    """Cancellation + deadline for one running pipeline.

    ``deadline_monotonic`` uses :func:`time.monotonic` because
    :meth:`ScanContext.remaining_seconds` does; mixing clocks would make every
    scanner believe it is already late.

    ``deadline_exceeded`` is set by the independent watchdog. Once it is set the
    execution is finished *logically*: no stage may write again and no report may
    be persisted, regardless of what the still-running scanner thread does.
    """

    task_id: UUID
    cancellation: CancellationToken
    deadline_monotonic: float
    runner: asyncio.Task[None] | None = None
    cancel_reason: str | None = None
    deadline_exceeded: bool = False

    def remaining(self) -> float:
        return self.deadline_monotonic - time.monotonic()

    def check(self) -> None:
        # The deadline wins over a concurrent cancellation: both are terminal,
        # but a task that ran out of budget must report ``SCAN_TIMEOUT`` even if
        # the watchdog also had to signal the cancellation token.
        if self.deadline_exceeded or self.remaining() <= 0:
            raise ScanDeadlineExceededError(f"scan deadline exceeded for task {self.task_id}")
        self.cancellation.raise_if_cancelled()

    def mark_deadline_exceeded(self) -> None:
        self.deadline_exceeded = True
        self.cancellation.cancel(f"scan deadline exceeded for task {self.task_id}")

    def request_cancel(self, reason: str) -> None:
        self.cancel_reason = reason
        self.cancellation.cancel(reason)
        runner = self.runner
        if runner is not None and not runner.done():
            runner.cancel()


@dataclass(frozen=True, slots=True)
class PipelineDependencies:
    """Everything the pipeline needs; assembled once by ``build_scan_stack``."""

    provider: RepositoryProvider
    snapshot_access: SnapshotAccess
    inventory_loader: InventoryLoader
    technology_detector: TechnologyDetector
    scanner_engine: ScannerEngine
    aggregator: RiskAggregator
    score_engine: ScoreEngine
    repositories: RepositoryStore
    tasks: ScanTaskStore
    reports: ReportStore
    cache: ReportCache
    events: EventBus
    publisher: ScanEventPublisher
    clock: Clock
    limits: ScanLimits
    policy: ScanPolicy
    rule_config: RuleConfig
    submissions: SubmissionRegistry = field(default_factory=SubmissionRegistry)
    #: Optional hook called after a report was persisted, so the repository row
    #: can record ``last_scanned_at`` (BE-06 ``mark_scanned``). It is a callable
    #: rather than part of ``RepositoryStore`` because the frozen port has no such
    #: method; a failure must never invalidate an already persisted report.
    mark_repository_scanned: Callable[[UUID], object] | None = None


@dataclass(frozen=True, slots=True)
class Completion:
    """Terminal outcome computed by the pipeline."""

    status: ScanStatus
    report_id: UUID | None = None
    message: str | None = None


class DefaultScanPipeline:
    """The :class:`~app.domain.ports.ScanPipeline` implementation."""

    def __init__(self, dependencies: PipelineDependencies) -> None:
        self._deps = dependencies
        self._active: dict[UUID, ExecutionHandle] = {}
        #: One lock per task serialises "read current state -> validate -> write"
        #: between stage updates and the terminal writer. Without it a
        #: cancellation that wins the race could be overwritten by a stage write
        #: that started from a stale in-memory copy (terminal states are
        #: irreversible; the store alone is not a concurrency guard).
        self._task_locks: dict[UUID, asyncio.Lock] = {}
        #: Set by :meth:`begin_shutdown`: a shutting-down process stops holding
        #: worker slots for threads it cannot terminate (nothing else can start).
        self._shutdown_requested = False

    # --- public API -------------------------------------------------------
    @property
    def dependencies(self) -> PipelineDependencies:
        """Wired collaborators (read-only; used by assembly diagnostics/tests)."""
        return self._deps

    @property
    def active_task_ids(self) -> tuple[UUID, ...]:
        return tuple(self._active)

    @property
    def active_handles(self) -> tuple[ExecutionHandle, ...]:
        return tuple(self._active.values())

    def handle_for(self, task_id: UUID) -> ExecutionHandle | None:
        return self._active.get(task_id)

    async def cancel(self, task_id: UUID) -> bool:
        handle = self._active.get(task_id)
        if handle is None:
            return False
        handle.request_cancel("cancelled by request")
        return True

    async def abandon(self, task_id: UUID, *, reason: str) -> bool:
        """Terminate a task that never started (still ``QUEUED``)."""
        deps = self._deps
        deps.submissions.discard(task_id)
        task = await call_sync(deps.tasks.get, task_id)
        if task is None or task.is_terminal:
            return False
        await self._write_terminal(task_id, status=ScanStatus.CANCELLED, message=reason)
        if self.handle_for(task_id) is None:
            # A task cancelled while still QUEUED never enters ``run``, so its
            # lock would otherwise stay in the registry for the process life.
            self._task_locks.pop(task_id, None)
        return True

    async def run(self, task_id: UUID) -> None:
        """Execute the pipeline. Never raises (contract of ``ScanPipeline``)."""
        deps = self._deps
        try:
            task = await call_sync(deps.tasks.get, task_id)
        except asyncio.CancelledError:
            # Shutdown before the first state write: leave no QUEUED zombie.
            await self._write_terminal(
                task_id,
                status=ScanStatus.CANCELLED,
                message="cancelled before the scan started",
            )
            return
        except Exception:  # pragma: no cover - store failure before any state
            logger.exception("could not load scan task", extra={"context": {"task_id": task_id}})
            return
        if task is None or task.is_terminal:
            deps.submissions.discard(task_id)
            return

        submission = deps.submissions.take(task_id)
        handle = ExecutionHandle(
            task_id=task_id,
            cancellation=CancellationToken(),
            deadline_monotonic=time.monotonic() + deps.limits.timeout_seconds,
        )
        tracker = ThreadTracker()
        self._active[task_id] = handle
        try:
            if submission is None:
                raise AppError(
                    ErrorCode.SCAN_INTERRUPTED,
                    "scan submission context is no longer available",
                )
            completion = await self._run_supervised(task, submission, handle, tracker)
            await self._write_terminal(
                task_id,
                status=completion.status,
                report_id=completion.report_id,
                message=completion.message,
            )
        except asyncio.CancelledError:
            # A cancelled coroutine still owns its resources; the cooperative
            # token tells us whether this was a requested stop or a hard kill.
            await self._write_terminal(
                task_id,
                status=ScanStatus.CANCELLED,
                message=handle.cancel_reason or "cancelled",
            )
        except ScanCancelledError:
            await self._write_terminal(
                task_id,
                status=ScanStatus.CANCELLED,
                message=handle.cancel_reason or "cancelled",
            )
        except (ScanDeadlineExceededError, TimeoutError):
            await self._write_terminal(
                task_id,
                status=ScanStatus.FAILED,
                error_code=ErrorCode.SCAN_TIMEOUT,
                message=f"scan exceeded the {deps.limits.timeout_seconds}s deadline",
            )
        except AppError as exc:
            await self._write_terminal(
                task_id,
                status=ScanStatus.FAILED,
                error_code=exc.code,
                message=exc.message,
            )
        except Exception as exc:
            logger.exception("unexpected scan failure", extra={"context": {"task_id": task_id}})
            await self._write_terminal(
                task_id,
                status=ScanStatus.FAILED,
                error_code=ErrorCode.INTERNAL_ERROR,
                message=redact_text(f"{type(exc).__name__}: {exc}")[:2000],
            )
        finally:
            self._active.pop(task_id, None)
            deps.submissions.discard(task_id)
            # Shielded: the port contract is "run never raises", and a second
            # cancellation during the drain must not skip resource bookkeeping.
            with CancelScope(shield=True):
                await self._hold_capacity_until_execution_ends(task_id, tracker)
            self._task_locks.pop(task_id, None)

    def begin_shutdown(self) -> None:
        """Stop holding worker slots for threads that cannot be terminated.

        Called by the orchestrator before it cancels in-flight scans. Nothing can
        be started anymore, so waiting for a runaway thread would only delay the
        shutdown; its snapshot release stays with the thread's idle hook.
        """
        self._shutdown_requested = True

    async def _run_supervised(
        self,
        task: ScanTask,
        submission: ScanSubmission,
        handle: ExecutionHandle,
        tracker: ThreadTracker,
    ) -> Completion:
        """Run the stages under an *independent* deadline watchdog (BE-AUD-001).

        The stages execute in their own :class:`asyncio.Task` so the deadline can
        be enforced without the scanners' cooperation: nothing about a scanner
        calling ``check_budget()`` decides whether the task times out. When the
        watchdog fires the stage task is cancelled, which unwinds the pipeline and
        hands the snapshot release to the still-running worker thread.
        """
        stage = asyncio.create_task(
            self._execute(task, submission, handle, tracker),
            name=f"scan-stage:{task.id}",
        )
        handle.runner = stage
        grace = self._deps.limits.deadline_grace_seconds
        remaining_budget = handle.deadline_monotonic + grace - time.monotonic()
        try:
            done, _ = await asyncio.wait({stage}, timeout=max(remaining_budget, 0.0))
        except asyncio.CancelledError:
            # ``run`` itself was cancelled (shutdown): never leave the stage behind.
            await self._retire_stage(stage)
            raise
        if stage in done:
            # May re-raise ``CancelledError`` for a requested cancel, or any
            # exception the stages produced.
            return stage.result()

        handle.mark_deadline_exceeded()
        logger.warning(
            "scan deadline exceeded without the scanner returning; the task is failed "
            "and the physical execution stays owned by its tracker",
            extra={
                "context": {
                    "task_id": str(task.id),
                    "timeout_seconds": self._deps.limits.timeout_seconds,
                    "grace_seconds": grace,
                }
            },
        )
        await self._retire_stage(stage)
        raise ScanDeadlineExceededError(f"scan deadline exceeded for task {task.id}")

    async def _retire_stage(self, stage: asyncio.Task[Completion]) -> None:
        """Cancel the stage task and let its ``finally`` blocks unwind."""
        if not stage.done():
            stage.cancel()
        with CancelScope(shield=True):
            await asyncio.wait({stage}, timeout=self._deps.limits.deadline_grace_seconds)
        if not stage.done():  # pragma: no cover - defensive
            logger.error(
                "the scan stages did not unwind after cancellation; the snapshot release "
                "remains deferred to the surviving thread",
            )
            # Retrieve a later outcome so asyncio never reports an unobserved task.
            stage.add_done_callback(_consume_task_result)
            return
        if stage.cancelled():
            return
        # Retrieve the result/exception so asyncio never reports it as unobserved.
        stage.exception()

    async def _hold_capacity_until_execution_ends(
        self,
        task_id: UUID,
        tracker: ThreadTracker,
    ) -> None:
        """Keep the worker slot until no thread of this task is left.

        The task is already terminal, but the worker may not start the next scan
        while a non-cooperative scanner thread is still reading the snapshot:
        releasing the slot would silently exceed ``SCAN_MAX_CONCURRENT``. The
        wait is unbounded on purpose (BE-FIX-01 §4.3) — an execution that cannot
        be killed keeps owning its capacity — and ends early on shutdown, where
        nothing else can start.
        """
        if not tracker.busy:
            return
        logger.warning(
            "scan finished logically but a worker thread is still running; the worker "
            "slot stays occupied until that thread returns",
            extra={"context": {"task_id": str(task_id)}},
        )
        last_report = time.monotonic()
        while True:
            if await tracker.wait_idle(_DRAIN_POLL_SECONDS):
                return
            if self._shutdown_requested:
                logger.error(
                    "shutdown while a scan thread is still running; the worker slot is "
                    "released at process exit and the snapshot release stays with the thread",
                    extra={"context": {"task_id": str(task_id)}},
                )
                return
            now = time.monotonic()
            if now - last_report >= _DRAIN_REPORT_INTERVAL_SECONDS:
                last_report = now
                logger.error(
                    "scan thread still running after the deadline; the worker slot and the "
                    "snapshot are still owned by that thread",
                    extra={"context": {"task_id": str(task_id)}},
                )

    # --- stages -----------------------------------------------------------
    async def _execute(
        self,
        task: ScanTask,
        submission: ScanSubmission,
        handle: ExecutionHandle,
        tracker: ThreadTracker,
    ) -> Completion:
        deps = self._deps
        task = await self._advance(
            task,
            ScanStatus.FETCHING,
            progress=5,
            current_stage="fetching repository metadata",
            started_at=deps.clock.now(),
            message=f"scan started for {submission.ref.full_name}",
        )

        handle.check()
        # BE-AUD-005: the admission path already resolved metadata + commit for
        # this exact submission. Re-fetching them doubled the GitHub API usage
        # and could anchor the scan on a different commit than admission
        # de-duplicated on. Submissions without that provenance stay
        # self-contained and resolve both here.
        if submission.resolved_at_admission:
            metadata = submission.metadata
        else:
            metadata = await self._bounded(
                deps.provider.get_metadata(submission.ref), handle, "metadata"
            )
        if not metadata.scannable:
            raise AppError(
                ErrorCode.REPOSITORY_NOT_FOUND,
                "private repositories are not scannable",
            )
        repository = await call_sync(deps.repositories.upsert, metadata)

        handle.check()
        if submission.resolved_at_admission:
            commit = submission.commit
        else:
            commit = await self._bounded(
                deps.provider.resolve_commit(submission.ref, metadata.default_branch),
                handle,
                "commit resolution",
            )
        task = await self._advance(
            task,
            ScanStatus.FETCHING,
            progress=10,
            current_stage="commit resolved",
            commit_sha=commit.sha,
        )

        task = await self._advance(
            task,
            ScanStatus.INDEXING,
            progress=20,
            current_stage="fetching snapshot",
        )
        handle.check()
        snapshot = await self._bounded(
            deps.provider.fetch_snapshot(submission.ref, commit.sha), handle, "snapshot"
        )
        try:
            return await self._scan_snapshot(
                task=task,
                submission=submission,
                metadata=metadata,
                commit=commit,
                repository_id=repository.id,
                snapshot=snapshot,
                handle=handle,
                tracker=tracker,
            )
        finally:
            await self._release_snapshot(snapshot, tracker)

    async def _scan_snapshot(
        self,
        *,
        task: ScanTask,
        submission: ScanSubmission,
        metadata: RepositoryMetadata,
        commit: CommitInfo,
        repository_id: UUID,
        snapshot: RepositorySnapshot,
        handle: ExecutionHandle,
        tracker: ThreadTracker,
    ) -> Completion:
        deps = self._deps
        inventory = await call_sync(deps.inventory_loader, snapshot, tracker=tracker)
        if inventory.eligible_files == 0:
            raise AppError(
                ErrorCode.REPOSITORY_EMPTY,
                "repository contains no scannable files",
            )
        reader = await call_sync(deps.snapshot_access.reader_for, snapshot, tracker=tracker)
        handle.check()
        technology = await call_sync(
            deps.technology_detector.detect, inventory, reader, tracker=tracker
        )
        task = await self._advance(
            task,
            ScanStatus.INDEXING,
            progress=25,
            current_stage="technology detected",
        )

        context = ScanContext(
            task_id=task.id,
            repository=submission.ref,
            metadata=metadata,
            commit=commit,
            snapshot=snapshot,
            inventory=inventory,
            reader=reader,
            technology=technology,
            policy=deps.policy,
            rule_config=deps.rule_config,
            scanner_config_hash=compute_scan_config_hash(deps.policy, deps.rule_config),
            deadline_monotonic=handle.deadline_monotonic,
            cancellation=handle.cancellation,
        )

        task = await self._advance(
            task,
            ScanStatus.SCANNING,
            progress=30,
            current_stage="scanning",
        )
        state: dict[str, ScanTask] = {"task": task}

        async def on_progress(execution, index: int, total: int) -> None:
            progress = 30 + int(40 * index / max(total, 1))
            state["task"] = await self._advance(
                state["task"],
                ScanStatus.SCANNING,
                progress=progress,
                current_stage=f"scanning:{execution.scanner_id}",
            )
            deps.publisher.emit(
                state["task"],
                message=f"{execution.scanner_id} finished ({execution.result.status.value})",
            )

        outcome = await deps.scanner_engine.run(context, on_progress=on_progress, tracker=tracker)
        task = state["task"]
        if outcome.all_failed:
            raise AppError(
                ErrorCode.SCANNER_EXECUTION_FAILED,
                "every registered scanner failed for this snapshot",
            )

        task = await self._advance(
            task,
            ScanStatus.SCORING,
            progress=80,
            current_stage="aggregating risk",
        )
        handle.check()
        aggregation = await call_sync(deps.aggregator.aggregate, outcome.results, deps.policy)
        score_input = ScoreInput(
            findings=aggregation.findings,
            rule_results=aggregation.rule_results,
            coverage=aggregation.coverage,
            applicability=applicability_for(technology),
        )
        score = await call_sync(deps.score_engine.score, score_input)

        task = await self._advance(
            task,
            ScanStatus.GENERATING_REPORT,
            progress=90,
            current_stage="persisting report",
        )
        report = self._build_report(
            task=task,
            metadata=metadata,
            commit=commit,
            repository_id=repository_id,
            technology=technology,
            coverage=aggregation.coverage,
            findings=aggregation.findings,
            rule_results=aggregation.rule_results,
            risk_summary=aggregation.risk_summary,
            score=score,
            scan_config_hash=context.scanner_config_hash,
        )
        # Last deadline guard before the immutable report is committed: once the
        # watchdog has fired the task is FAILED and must not gain a success
        # report. The check cannot close the race with an already running DB
        # write, but it removes every window this process controls.
        handle.check()
        await call_sync(deps.reports.save, report)
        await self._mark_repository_scanned(repository_id, task.id)

        if report.is_cacheable:
            # force_rescan skips the *lookup*, not the cache update: a fresh
            # complete report becomes the new cache pointer, old reports stay.
            # A cache write is an optimisation: it must not turn a persisted,
            # valid report into a FAILED task.
            try:
                await call_sync(deps.cache.store, report.cache_key(), report.id)
            except Exception:
                logger.warning(
                    "report cache update failed; the report is still valid",
                    exc_info=True,
                    extra={"context": {"task_id": str(task.id), "report_id": str(report.id)}},
                )

        status = ScanStatus.COMPLETED if report.coverage.complete else ScanStatus.PARTIAL
        return Completion(
            status=status,
            report_id=report.id,
            message="report generated" if status is ScanStatus.COMPLETED else "partial scan",
        )

    async def _mark_repository_scanned(self, repository_id: UUID, task_id: UUID) -> None:
        """Record ``Repository.last_scanned_at`` without risking the report.

        The report is already committed at this point, so a bookkeeping failure is
        logged and ignored (same rule as the cache pointer update).
        """
        hook = self._deps.mark_repository_scanned
        if hook is None:
            return
        try:
            await call_sync(hook, repository_id)
        except Exception:
            logger.warning(
                "could not record last_scanned_at; the report stays valid",
                exc_info=True,
                extra={"context": {"task_id": str(task_id)}},
            )

    # --- task bookkeeping -------------------------------------------------
    def _lock_for(self, task_id: UUID) -> asyncio.Lock:
        lock = self._task_locks.get(task_id)
        if lock is None:
            lock = asyncio.Lock()
            self._task_locks[task_id] = lock
        return lock

    async def _advance(self, task: ScanTask, status: ScanStatus, **changes: object) -> ScanTask:
        """Persist one stage transition against the *current* stored row.

        The lock plus the re-read make read-modify-write atomic on the event
        loop, so a concurrent cancellation/abandon cannot be overwritten by a
        stage update that was derived from an older in-memory copy.
        """
        deps = self._deps
        async with self._lock_for(task.id):
            current = await call_sync(deps.tasks.get, task.id)
            if current is None or current.is_terminal:
                raise ScanCancelledError(
                    f"task {task.id} reached {current.status.value if current else 'nothing'} "
                    f"before it could enter {status.value}"
                )
            ensure_transition(current.status, status)
            requested = changes.pop("progress", None)
            progress = resolve_progress(
                current.progress,
                status,
                int(requested) if isinstance(requested, int) else None,
            )
            current_stage = changes.pop("current_stage", None)
            message = changes.pop("message", None)
            payload: dict[str, object] = {"status": status, "progress": progress}
            if isinstance(current_stage, str):
                payload["current_stage"] = current_stage
            payload.update(changes)
            updated = apply_update(current, **payload)
            persisted = await self._commit(updated)
            # Leaving QUEUED is exactly "the scan started": one frame, no duplicate.
            event = ScanEventType.STARTED if current.status is ScanStatus.QUEUED else None
            deps.publisher.emit(
                persisted,
                event=event,
                message=message if isinstance(message, str) else None,
            )
            return persisted

    async def _commit(self, task: ScanTask) -> ScanTask:
        """Write one task row and never lose track of the worker thread.

        ``asyncio`` cancellation raises in the awaiting coroutine immediately
        while the store thread keeps running. Waiting for that thread before
        propagating the cancellation is what makes the per-task lock meaningful:
        a late stage update can no longer commit after the terminal state.
        """
        tracker = ThreadTracker()
        try:
            return await call_sync(self._deps.tasks.update, task, tracker=tracker)
        except asyncio.CancelledError:
            await tracker.wait_idle(self._deps.limits.abandon_grace_seconds)
            raise

    async def _write_terminal(
        self,
        task_id: UUID,
        *,
        status: ScanStatus,
        report_id: UUID | None = None,
        error_code: ErrorCode | None = None,
        message: str | None = None,
    ) -> None:
        """Single writer of terminal task state.

        Exceptions are logged, never propagated: the ``ScanPipeline`` port
        promises that ``run`` does not raise, and there is no caller that could
        recover from a failed terminal write anyway.
        """
        deps = self._deps
        try:
            async with self._lock_for(task_id):
                with CancelScope(shield=True):
                    current = await call_sync(deps.tasks.get, task_id)
                    if current is None or current.is_terminal:
                        return
                    ensure_transition(current.status, status)
                    finished_at = deps.clock.now()
                    if current.started_at is not None and finished_at < current.started_at:
                        finished_at = current.started_at
                    if finished_at < current.created_at:
                        finished_at = current.created_at
                    payload: dict[str, object] = {
                        "status": status,
                        "finished_at": finished_at,
                        "current_stage": status.value,
                    }
                    if status in {ScanStatus.COMPLETED, ScanStatus.PARTIAL}:
                        payload["progress"] = 100
                    if report_id is not None:
                        payload["report_id"] = report_id
                    if error_code is not None:
                        payload["error_code"] = str(error_code)
                    if message is not None:
                        payload["error_message"] = redact_text(message)[:2000]
                    updated = apply_update(current, **payload)
                    persisted = await self._commit(updated)
                    deps.publisher.emit(
                        persisted,
                        event=event_for_status(status),
                        message=message,
                    )
                    deps.events.close(task_id)
                    # BE-AUD-008: only *after* the terminal frame was offered to
                    # every subscriber may the in-memory sequence be dropped. The
                    # bus keeps the queued frame, so an active client still receives
                    # it; a later subscriber rebuilds the terminal frame from the
                    # persisted task row (no replay table needed).
                    deps.publisher.forget(task_id)
                    logger.info(
                        "scan finished",
                        extra={
                            "context": {
                                "task_id": str(task_id),
                                "status": status.value,
                                "report_id": str(report_id) if report_id else None,
                            }
                        },
                    )
        except asyncio.CancelledError:
            raise
        except Exception:
            # A failed terminal write must not leave SSE clients waiting for an
            # event that will never arrive; closing ends their streams.
            deps.events.close(task_id)
            deps.publisher.forget(task_id)
            logger.exception(
                "could not persist the terminal scan state",
                extra={"context": {"task_id": str(task_id), "status": status.value}},
            )

    # --- helpers ----------------------------------------------------------
    async def _release_snapshot(
        self,
        snapshot: RepositorySnapshot,
        tracker: ThreadTracker,
    ) -> None:
        """Release the workspace, or defer it while a thread still uses it.

        A cancelled or timed-out pipeline may still have a scanner thread
        running. Deleting the snapshot then would pull the files out from under
        that thread, so the release is handed to whichever thread finishes last.
        The task state is already terminal at this point: external state, actual
        execution and resource release are three different moments.
        """
        deps = self._deps

        def _release() -> None:
            deps.snapshot_access.release(snapshot)

        with CancelScope(shield=True):
            if tracker.busy:
                tracker.on_idle(_release)
                logger.warning(
                    "snapshot release deferred until the scanner thread finished",
                    extra={"context": {"snapshot_id": str(snapshot.snapshot_id)}},
                )
                return
            try:
                await call_sync(deps.snapshot_access.release, snapshot)
            except asyncio.CancelledError:
                # Never lose the release: hand it to the tracker as a fallback.
                tracker.on_idle(_release)
                raise
            except Exception:
                # A cleanup failure must not rewrite a report that was already
                # persisted, so the outcome is preserved and the release is
                # retried (and logged) instead of failing the scan.
                tracker.on_idle(_release)
                logger.exception(
                    "snapshot release failed; retried through the idle hook",
                    extra={"context": {"snapshot_id": str(snapshot.snapshot_id)}},
                )

    async def _bounded(
        self,
        awaitable: Awaitable[T],
        handle: ExecutionHandle,
        stage: str,
    ) -> T:
        handle.check()
        try:
            async with asyncio.timeout(handle.remaining()):
                return await awaitable
        except TimeoutError as exc:
            raise ScanDeadlineExceededError(f"{stage} exceeded the scan deadline") from exc

    def _build_report(
        self,
        *,
        task: ScanTask,
        metadata: RepositoryMetadata,
        commit: CommitInfo,
        repository_id: UUID,
        technology: TechnologyProfile,
        coverage: ScanCoverage,
        findings: tuple[Finding, ...],
        rule_results: tuple[RuleResult, ...],
        risk_summary: RiskSummary,
        score: ReadinessScore,
        scan_config_hash: str,
    ) -> Report:
        return Report(
            id=uuid4(),
            repository_id=repository_id,
            task_id=task.id,
            provider=metadata.provider,
            provider_repository_id=metadata.provider_repository_id,
            commit_sha=commit.sha,
            branch=commit.branch or metadata.default_branch,
            schema_version=SCHEMA_VERSION,
            engine_version=ENGINE_VERSION,
            rule_version=RULE_VERSION,
            scoring_version=SCORING_VERSION,
            scan_policy_version=SCAN_POLICY_VERSION,
            scan_config_hash=scan_config_hash,
            technologies=flatten_technologies(technology),
            projects=technology.projects,
            coverage=coverage,
            score=score,
            risk_summary=risk_summary,
            rule_results=rule_results,
            findings=findings,
            ai_status=AIStatus.NOT_REQUESTED,
            created_at=self._deps.clock.now(),
        )


def applicability_for(technology: TechnologyProfile) -> dict[RiskCategory, bool]:
    """Frozen dimension applicability (CONTRACTS.md §5.3).

    Only ``PLATFORM``/``PORTABILITY`` can be inapplicable and only when the
    repository is documentation-only. A missing entry point or the absence of
    Windows scripts must never disable a dimension.
    """
    documentation_only = technology.is_documentation_only
    return {
        RiskCategory.COMPLETENESS: True,
        RiskCategory.PLATFORM: not documentation_only,
        RiskCategory.PORTABILITY: not documentation_only,
        RiskCategory.SECURITY: True,
    }


def flatten_technologies(technology: TechnologyProfile) -> tuple[Technology, ...]:
    """Deduplicate project-level technologies into a repository-level tuple."""
    seen: dict[tuple[str, TechnologyKind], Technology] = {}
    for project in technology.projects:
        for item in project.technologies:
            seen.setdefault((item.name.lower(), item.kind), item)
    return tuple(seen.values())


__all__ = [
    "Completion",
    "DefaultScanPipeline",
    "ExecutionHandle",
    "InventoryLoader",
    "PipelineDependencies",
    "ScanSubmission",
    "SubmissionRegistry",
    "applicability_for",
    "flatten_technologies",
]
