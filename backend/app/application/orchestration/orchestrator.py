"""Scan orchestrator: admission control, task merging, caching and lifecycle.

Admission is the only place that decides what a ``POST /scans`` becomes:

* a **cache hit** creates an already-terminal task (``cache_hit=True``) that
  references the existing complete report — no scanning happens;
* a **merge** reuses the still-active task of the same repository/commit, so
  concurrent identical submissions can never start two scans of the same commit;
* a **fresh task** is created only after the bounded queue confirmed capacity,
  otherwise the request fails with ``SCAN_QUEUE_FULL`` and no task row exists.

``force_rescan`` skips the historical cache lookup but still merges into an
already running task for the same commit.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from app.application.orchestration.event_bus import EventBus, EventSubscription, ScanEventPublisher
from app.application.orchestration.execution import call_sync
from app.application.orchestration.pipeline import (
    DefaultScanPipeline,
    ScanSubmission,
    SubmissionRegistry,
)
from app.application.orchestration.runtime import ScanLimits
from app.application.orchestration.task_executor import ScanQueueFullError, TaskExecutor
from app.core.errors import AppError, ErrorCode
from app.core.versions import (
    ENGINE_VERSION,
    RULE_VERSION,
    SCAN_POLICY_VERSION,
    SCORING_VERSION,
)
from app.domain.enums import ScanStatus
from app.domain.models.report import Report, ReportCacheKey
from app.domain.models.repository import CommitInfo, RepositoryMetadata
from app.domain.models.scanning import RuleConfig, ScanPolicy, compute_scan_config_hash
from app.domain.models.task import ScanTask
from app.domain.ports.persistence import ReportCache, RepositoryStore, ScanTaskStore
from app.domain.ports.repository import RepositoryProvider
from app.domain.ports.support import Clock

logger = logging.getLogger("repolens.orchestration.orchestrator")

#: Persisted on every task that a restart interrupted (CONTRACTS.md §2.1).
INTERRUPTED_REASON = "application restarted while the scan was still active"
SHUTDOWN_REASON = "application shutdown interrupted the scan"


@dataclass(frozen=True, slots=True)
class AcceptedScan:
    """Outcome of one ``POST /scans`` admission."""

    task: ScanTask
    merged: bool = False
    cache_hit: bool = False


@dataclass(frozen=True, slots=True)
class StartupReport:
    """Result of the startup recovery pass."""

    interrupted_tasks: int = 0


@dataclass(frozen=True, slots=True)
class OrchestratorDependencies:
    provider: RepositoryProvider
    repositories: RepositoryStore
    tasks: ScanTaskStore
    cache: ReportCache
    events: EventBus
    publisher: ScanEventPublisher
    executor: TaskExecutor
    pipeline: DefaultScanPipeline
    submissions: SubmissionRegistry
    clock: Clock
    limits: ScanLimits
    policy: ScanPolicy
    rule_config: RuleConfig


class ScanOrchestrator:
    """Entry point used by the REST layer and by the application lifespan."""

    def __init__(self, dependencies: OrchestratorDependencies) -> None:
        self._deps = dependencies
        self._admission_lock = asyncio.Lock()
        self._started = False
        self._accepting = False

    @property
    def dependencies(self) -> OrchestratorDependencies:
        """Wired collaborators (read-only; used by assembly diagnostics/tests)."""
        return self._deps

    @property
    def is_started(self) -> bool:
        return self._started

    @property
    def is_accepting(self) -> bool:
        return self._accepting

    # --- lifecycle --------------------------------------------------------
    async def start(self) -> StartupReport:
        """Recover leftover tasks, then start accepting work."""
        report = StartupReport(interrupted_tasks=await self.recover_stale_tasks())
        await self._deps.executor.start()
        self._started = True
        self._accepting = True
        logger.info(
            "scan orchestrator started",
            extra={
                "context": {
                    "interrupted_tasks": report.interrupted_tasks,
                    "max_concurrent": self._deps.limits.max_concurrent,
                    "max_queued": self._deps.limits.max_queued,
                }
            },
        )
        return report

    async def stop(self) -> None:
        """Stop intake, cancel in-flight scans, clean up the executor.

        The admission lock is acquired after the flag flip so that a submission
        already inside the critical section finishes (and its task is queued)
        before the queue is drained. Anything that arrives later sees
        ``_accepting=False`` and is rejected without creating a task row.
        """
        self._accepting = False
        async with self._admission_lock:
            pass
        # A shutdown must not wait for scanner threads that cannot be killed:
        # nothing else is going to start, and each leaked thread keeps the
        # release of its own snapshot (see ``Pipeline.begin_shutdown``).
        self._deps.pipeline.begin_shutdown()
        for handle in self._deps.pipeline.active_handles:
            handle.request_cancel(SHUTDOWN_REASON)
        await self._deps.executor.stop()
        for task_id in self._deps.executor.drain_pending():
            await self._deps.pipeline.abandon(task_id, reason=SHUTDOWN_REASON)
        self._deps.events.close_all()
        self._started = False
        logger.info("scan orchestrator stopped")

    async def recover_stale_tasks(self) -> int:
        """Mark non-terminal tasks left behind by a previous process as FAILED."""
        changed = await call_sync(
            self._deps.tasks.fail_stale_active,
            reason=INTERRUPTED_REASON,
        )
        if changed:
            logger.warning(
                "interrupted scan tasks marked as failed",
                extra={"context": {"count": changed, "error_code": ErrorCode.SCAN_INTERRUPTED}},
            )
        return int(changed)

    # --- admission --------------------------------------------------------
    async def submit(self, repository_url: str, *, force_rescan: bool = False) -> AcceptedScan:
        """Validate, de-duplicate and enqueue one scan request."""
        deps = self._deps
        if not self._accepting:
            raise AppError(ErrorCode.SCAN_INTERRUPTED, "the scan service is not accepting work")

        ref = deps.provider.validate_url(repository_url)
        metadata = await deps.provider.get_metadata(ref)
        if not metadata.scannable:
            raise AppError(
                ErrorCode.REPOSITORY_NOT_FOUND,
                "private repositories are not scannable",
            )
        repository = await call_sync(deps.repositories.upsert, metadata)
        commit = await deps.provider.resolve_commit(ref, metadata.default_branch)

        async with self._admission_lock:
            # Re-check inside the critical section: ``stop`` flips the flag and
            # then waits for this lock, so no task can be created afterwards.
            if not self._accepting:
                raise AppError(ErrorCode.SCAN_INTERRUPTED, "the scan service is shutting down")
            if not force_rescan:
                cached = await self._lookup_cache(metadata, commit)
                if cached is not None:
                    task = await self._complete_from_cache(repository.id, commit, cached)
                    return AcceptedScan(task=task, cache_hit=True)

            active = await call_sync(deps.tasks.find_active, repository.id, commit.sha)
            if active is not None:
                # Same repository *and* same commit: join the existing run.
                # Different commits fall through and scan independently.
                return AcceptedScan(task=active, merged=True, cache_hit=active.cache_hit)

            if not deps.executor.is_accepting:
                # Shutting down, not saturated: a 429 would be misleading.
                raise AppError(ErrorCode.SCAN_INTERRUPTED, "the scan executor is shutting down")
            if not deps.executor.can_accept():
                raise ScanQueueFullError(
                    message="scan queue is full, retry later",
                    details={"max_queued": deps.limits.max_queued},
                )

            task = ScanTask(
                id=uuid4(),
                repository_id=repository.id,
                commit_sha=commit.sha,
                status=ScanStatus.QUEUED,
                progress=0,
                current_stage=ScanStatus.QUEUED.value,
                cache_hit=False,
                created_at=deps.clock.now(),
            )
            created = await call_sync(deps.tasks.create, task)
            deps.submissions.add(
                created.id,
                ScanSubmission(
                    ref=ref,
                    metadata=metadata,
                    commit=commit,
                    force_rescan=force_rescan,
                    # BE-AUD-005: these were fetched for *this* submission, so the
                    # pipeline reuses them instead of issuing a second GitHub call.
                    resolved_at_admission=True,
                ),
            )
            try:
                deps.executor.submit(created.id)
            except BaseException:
                # Never leave a QUEUED zombie behind when the hand-off fails
                # (shutdown can start during the ``tasks.create`` await).
                deps.submissions.discard(created.id)
                await self._deps.pipeline.abandon(
                    created.id,
                    reason="scan submission could not be queued",
                )
                raise
            logger.info(
                "scan accepted",
                extra={
                    "context": {
                        "task_id": str(created.id),
                        "repository": metadata.full_name,
                        "force_rescan": force_rescan,
                    }
                },
            )
            return AcceptedScan(task=created)

    # --- queries ----------------------------------------------------------
    async def get_task(self, task_id: UUID) -> ScanTask:
        task = await call_sync(self._deps.tasks.get, task_id)
        if task is None:
            raise AppError(ErrorCode.SCAN_NOT_FOUND)
        return task

    async def cancel(self, task_id: UUID) -> ScanTask:
        """Cooperative cancellation. Terminal tasks are rejected with 409."""
        task = await self.get_task(task_id)
        if task.is_terminal:
            raise AppError(
                ErrorCode.SCAN_NOT_CANCELLABLE,
                details={"status": task.status.value},
            )
        handle = self._deps.pipeline.handle_for(task_id)
        if handle is not None:
            await self._deps.pipeline.cancel(task_id)
        else:
            await self._deps.pipeline.abandon(task_id, reason="cancelled by request")
        return await self.get_task(task_id)

    def subscribe(self, task_id: UUID) -> EventSubscription:
        return self._deps.events.subscribe(task_id)

    def unsubscribe(self, subscription: EventSubscription) -> None:
        self._deps.events.unsubscribe(subscription)

    def current_sequence(self, task_id: UUID) -> int:
        return self._deps.publisher.current_sequence(task_id)

    def snapshot_event(self, task: ScanTask, *, sequence: int):
        return self._deps.publisher.snapshot(task, sequence=sequence)

    # --- internals --------------------------------------------------------
    def _cache_key(self, metadata: RepositoryMetadata, commit: CommitInfo) -> ReportCacheKey:
        deps = self._deps
        return ReportCacheKey(
            provider=metadata.provider,
            provider_repository_id=metadata.provider_repository_id,
            commit_sha=commit.sha,
            engine_version=ENGINE_VERSION,
            rule_version=RULE_VERSION,
            scoring_version=SCORING_VERSION,
            scan_policy_version=SCAN_POLICY_VERSION,
            scan_config_hash=compute_scan_config_hash(deps.policy, deps.rule_config),
        )

    async def _lookup_cache(
        self,
        metadata: RepositoryMetadata,
        commit: CommitInfo,
    ) -> Report | None:
        report = await call_sync(self._deps.cache.lookup, self._cache_key(metadata, commit))
        if report is None:
            return None
        if not report.is_cacheable:
            # The port promises cacheable reports only; never trust a partial
            # report even if a broken cache hands one back.
            return None
        return report

    async def _complete_from_cache(
        self,
        repository_id: UUID,
        commit: CommitInfo,
        report: Report,
    ) -> ScanTask:
        deps = self._deps
        now: datetime = deps.clock.now()
        task = ScanTask(
            id=uuid4(),
            repository_id=repository_id,
            commit_sha=report.commit_sha,
            status=ScanStatus.COMPLETED,
            progress=100,
            current_stage=ScanStatus.COMPLETED.value,
            report_id=report.id,
            cache_hit=True,
            created_at=now,
            started_at=now,
            finished_at=now,
        )
        created = await call_sync(deps.tasks.create, task)
        deps.publisher.emit(created, message="report served from cache")
        deps.events.close(created.id)
        # The task is terminal from the first frame on: its sequence counter is
        # released immediately (a later SSE subscriber rebuilds the terminal
        # frame from the persisted row, see BE-AUD-008).
        deps.publisher.forget(created.id)
        logger.info(
            "scan served from cache",
            extra={
                "context": {
                    "task_id": str(created.id),
                    "report_id": str(report.id),
                    "commit_sha": commit.sha,
                }
            },
        )
        return created


__all__ = [
    "INTERRUPTED_REASON",
    "SHUTDOWN_REASON",
    "AcceptedScan",
    "OrchestratorDependencies",
    "ScanOrchestrator",
    "StartupReport",
]
