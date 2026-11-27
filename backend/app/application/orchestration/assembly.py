"""One-call assembly of the scan stack.

BE-09 owns ``app/main.py`` and ``app/api/deps.py``; this module gives the
application exactly one object to build and two lifecycle methods to call::

    stack = build_scan_stack(settings=settings, ...)
    app.state.scan_orchestrator = stack.orchestrator
    app.state.report_service = stack.reports

    @asynccontextmanager
    async def lifespan(app):
        await stack.start()
        try:
            yield
        finally:
            await stack.stop()

No global singleton is created here: tests build their own stack with fakes and
wire a local FastAPI app, and production wiring stays explicit.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from uuid import UUID

from app.application.orchestration.event_bus import EventBus, ScanEventPublisher
from app.application.orchestration.orchestrator import (
    OrchestratorDependencies,
    ScanOrchestrator,
    StartupReport,
)
from app.application.orchestration.pipeline import (
    DefaultScanPipeline,
    InventoryLoader,
    PipelineDependencies,
    SubmissionRegistry,
)
from app.application.orchestration.rule_registry import RuleRegistry
from app.application.orchestration.runtime import (
    ScanLimits,
    build_rule_config,
    build_scan_policy,
)
from app.application.orchestration.scanner_engine import ScannerEngine
from app.application.orchestration.task_executor import TaskExecutor
from app.application.services.report_service import AIAdvisor, ReportService
from app.application.services.scan_events import TaskEventStreamer
from app.core.config import Settings
from app.core.errors import AppError
from app.domain.models.scanning import RuleConfig, ScanPolicy
from app.domain.models.task import ScanTask
from app.domain.ports.files import SnapshotAccess
from app.domain.ports.persistence import (
    AIAdviceStore,
    FindingStore,
    ReportCache,
    ReportStore,
    RepositoryStore,
    ScanTaskStore,
)
from app.domain.ports.repository import RepositoryProvider
from app.domain.ports.scanner import Scanner, TechnologyDetector
from app.domain.ports.scoring import RiskAggregator, ScoreEngine
from app.domain.ports.support import Clock, ReportExporter


@dataclass(frozen=True, slots=True)
class ScanStack:
    """Fully wired scan subsystem plus its lifecycle entry points."""

    orchestrator: ScanOrchestrator
    pipeline: DefaultScanPipeline
    executor: TaskExecutor
    events: EventBus
    publisher: ScanEventPublisher
    streamer: TaskEventStreamer
    reports: ReportService
    registry: RuleRegistry
    limits: ScanLimits

    async def start(self) -> StartupReport:
        """Mark interrupted tasks FAILED, then start the worker pool."""
        return await self.orchestrator.start()

    async def stop(self) -> None:
        """Stop intake, cancel in-flight scans, tear the executor down."""
        await self.orchestrator.stop()


def build_scan_stack(
    *,
    settings: Settings,
    clock: Clock,
    provider: RepositoryProvider,
    snapshot_access: SnapshotAccess,
    inventory_loader: InventoryLoader,
    technology_detector: TechnologyDetector,
    scanners: Sequence[Scanner] | RuleRegistry,
    aggregator: RiskAggregator,
    score_engine: ScoreEngine,
    repository_store: RepositoryStore,
    task_store: ScanTaskStore,
    report_store: ReportStore,
    finding_store: FindingStore,
    report_cache: ReportCache,
    ai_advice_store: AIAdviceStore,
    ai_advisor: AIAdvisor | None = None,
    exporters: Sequence[ReportExporter] = (),
    mark_repository_scanned: Callable[[UUID], object] | None = None,
    limits: ScanLimits | None = None,
    policy: ScanPolicy | None = None,
    rule_config: RuleConfig | None = None,
    subscriber_queue_size: int = 64,
) -> ScanStack:
    """Build the orchestrator, pipeline, executor, event bus and services."""
    resolved_limits = limits or ScanLimits.from_settings(settings)
    resolved_policy = policy or build_scan_policy(settings)
    resolved_rules = rule_config or build_rule_config()

    registry = scanners if isinstance(scanners, RuleRegistry) else _build_registry(scanners)
    events = EventBus(subscriber_queue_size=subscriber_queue_size)
    publisher = ScanEventPublisher(bus=events, clock=clock)
    submissions = SubmissionRegistry()
    pipeline = DefaultScanPipeline(
        PipelineDependencies(
            provider=provider,
            snapshot_access=snapshot_access,
            inventory_loader=inventory_loader,
            technology_detector=technology_detector,
            scanner_engine=ScannerEngine(registry),
            aggregator=aggregator,
            score_engine=score_engine,
            repositories=repository_store,
            tasks=task_store,
            reports=report_store,
            cache=report_cache,
            events=events,
            publisher=publisher,
            clock=clock,
            limits=resolved_limits,
            policy=resolved_policy,
            rule_config=resolved_rules,
            submissions=submissions,
            mark_repository_scanned=mark_repository_scanned,
        )
    )
    executor = TaskExecutor(pipeline=pipeline, limits=resolved_limits)
    orchestrator = ScanOrchestrator(
        OrchestratorDependencies(
            provider=provider,
            repositories=repository_store,
            tasks=task_store,
            cache=report_cache,
            events=events,
            publisher=publisher,
            executor=executor,
            pipeline=pipeline,
            submissions=submissions,
            clock=clock,
            limits=resolved_limits,
            policy=resolved_policy,
            rule_config=resolved_rules,
        )
    )

    async def load_task(task_id: UUID) -> ScanTask | None:
        try:
            return await orchestrator.get_task(task_id)
        except AppError:
            return None

    streamer = TaskEventStreamer(
        bus=events,
        publisher=publisher,
        clock=clock,
        load_task=load_task,
        heartbeat_seconds=resolved_limits.heartbeat_seconds,
    )
    reports = ReportService(
        reports=report_store,
        findings=finding_store,
        ai_advice=ai_advice_store,
        advisor=ai_advisor,
        exporters=exporters,
    )
    return ScanStack(
        orchestrator=orchestrator,
        pipeline=pipeline,
        executor=executor,
        events=events,
        publisher=publisher,
        streamer=streamer,
        reports=reports,
        registry=registry,
        limits=resolved_limits,
    )


def _build_registry(scanners: Sequence[Scanner]) -> RuleRegistry:
    registry = RuleRegistry()
    for scanner in scanners:
        registry.register(scanner)
    return registry


__all__ = ["ScanStack", "build_scan_stack"]
