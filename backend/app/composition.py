"""Single production composition root (owner: BE-09).

Everything the running service needs is constructed **once** here and handed to
``app/main.py`` as an immutable :class:`AppComponents`. The rules this module
enforces:

* no test double is ever imported here (``tests/fakes`` must not reach
  production wiring — see CONTRACTS.md §13.2);
* every collaborator is constructed exactly once and shared: one
  :class:`~app.infrastructure.storage.snapshot.SnapshotManager` for both the
  provider and the pipeline, one :class:`httpx.AsyncClient` tree (owned by the
  provider), one SQLite ``Database`` handle for all six stores and the cache;
* the four real scanners are registered in one
  :class:`~app.application.orchestration.rule_registry.RuleRegistry` inside
  :func:`build_scan_stack`, so the pipeline and the REST/SSE layer share the same
  queue, event bus and orchestrator;
* nothing here computes a score or a finding — BE-05 owns that, this module only
  injects it.

Startup order (``AppComponents.start``) is fixed by the contract:
temporary snapshot recovery → stale task recovery → worker pool → readiness.
Shutdown order (``AppComponents.stop``) is the mirror image: stop accepting →
cancel running work → release snapshots (never while a thread owns them) →
close HTTP → dispose the database pool.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

import anyio

from app.application.ai import AIAdvisorService
from app.application.export import ReportExportRegistry
from app.application.orchestration.assembly import ScanStack, build_scan_stack
from app.application.orchestration.orchestrator import ScanOrchestrator, StartupReport
from app.application.orchestration.runtime import (
    ScanLimits,
    build_rule_config,
    build_scan_policy,
)
from app.application.services.report_service import ReportService
from app.core.clock import SystemClock
from app.core.config import Settings
from app.domain.enums import ExportFormat
from app.domain.models.scanning import RuleConfig, ScanPolicy
from app.domain.ports.repository import RepositoryProvider
from app.domain.ports.scanner import Scanner
from app.domain.ports.support import Clock, ReportExporter
from app.domain.rules.aggregation import DefaultRiskAggregator
from app.domain.scanners.completeness import CompletenessScanner
from app.domain.scanners.platform import PlatformScanner
from app.domain.scanners.portability import PortabilityScanner
from app.domain.scanners.security import SecurityScanner
from app.domain.scanners.technology import DefaultTechnologyDetector
from app.domain.scoring.engine import DefaultScoreEngine
from app.infrastructure.cache import SqlReportCache, build_report_cache
from app.infrastructure.llm import ProviderFactory
from app.infrastructure.persistence import StoreBundle, build_store_bundle_from_settings
from app.infrastructure.persistence.database import Database
from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.security import GitleaksSecretEngine, HmacRedactor
from app.infrastructure.storage.snapshot import SnapshotManager

logger = logging.getLogger("repolens.composition")

#: Execution order of the four dimensions. Deterministic: registration order is
#: the execution order of ``ScannerEngine``.
SCANNER_ORDER: Final[tuple[str, ...]] = (
    "completeness",
    "platform",
    "portability",
    "security",
)

#: Builds the repository provider over the shared snapshot manager.
ProviderBuilder = Callable[[Settings, SnapshotManager, Clock], RepositoryProvider]


@dataclass(frozen=True, slots=True)
class AppComponents:
    """Fully wired application graph (one instance per process)."""

    settings: Settings
    clock: SystemClock
    database: Database
    stores: StoreBundle
    report_cache: SqlReportCache
    redactor: HmacRedactor
    snapshots: SnapshotManager
    provider: RepositoryProvider
    policy: ScanPolicy
    rule_config: RuleConfig
    technology_detector: DefaultTechnologyDetector
    scanners: tuple[Scanner, ...]
    secret_engine: GitleaksSecretEngine
    aggregator: DefaultRiskAggregator
    score_engine: DefaultScoreEngine
    ai_advisor: AIAdvisorService
    exporters: tuple[ReportExporter, ...]
    stack: ScanStack
    built_at: datetime

    # --- introspection ----------------------------------------------------
    @property
    def orchestrator(self) -> ScanOrchestrator:
        return self.stack.orchestrator

    @property
    def reports(self) -> ReportService:
        return self.stack.reports

    # --- lifecycle --------------------------------------------------------
    async def start(self) -> StartupReport:
        """Recover state, then accept work.

        ``SnapshotManager.cleanup_orphans`` already ran during construction: a
        leftover snapshot directory from a previous process must never be
        attributed to a new scan.
        """
        report = await self.stack.start()
        logger.info(
            "scan stack started",
            extra={
                "context": {
                    "interrupted_tasks": report.interrupted_tasks,
                    "scanners": [registration.scanner_id for registration in self.stack.registry],
                    "scanner_count": len(self.stack.registry),
                    "missing_categories": [
                        category.value for category in self.stack.registry.missing_categories()
                    ],
                    "max_concurrent": self.stack.limits.max_concurrent,
                    "max_queued": self.stack.limits.max_queued,
                    "ai_mode": self.settings.ai_mode.value,
                    "gitleaks_available": self.gitleaks_available,
                }
            },
        )
        return report

    async def stop(self) -> None:
        """Tear everything down without deleting files a worker still owns."""
        try:
            await self.stack.stop()
        finally:
            # Leftovers that no pipeline owns anymore (e.g. a deferred release
            # whose thread already returned). ``release_all`` is idempotent and
            # only removes directories under ``WORK_DIR``.
            released = await anyio.to_thread.run_sync(self.snapshots.release_all)
            if released:
                logger.info(
                    "leftover snapshots released on shutdown",
                    extra={"context": {"count": released}},
                )
            close = getattr(self.provider, "aclose", None)
            if close is not None:
                await close()
            await anyio.to_thread.run_sync(self.database.dispose)
            logger.info("application components stopped")

    @property
    def gitleaks_available(self) -> bool:
        """Whether the real Gitleaks binary is reachable (a degraded engine is
        reported as ``partial`` coverage, never hidden)."""
        try:
            return bool(self.secret_engine.is_available())
        except Exception:  # pragma: no cover - defensive
            return False


async def build_components(
    settings: Settings,
    *,
    clock: SystemClock | None = None,
    provider_builder: ProviderBuilder | None = None,
    gitleaks_binary: str = "gitleaks",
) -> AppComponents:
    """Construct the whole application graph.

    Blocking work (SQLite DDL, snapshot scanning) runs in a worker thread; the
    event loop is never blocked during startup.

    ``provider_builder`` is the *only* integration seam: a test may replace the
    network layer (which is the one thing an offline test cannot exercise) while
    every other collaborator stays the production implementation. It defaults to
    the real :class:`GitHubProvider`.
    """
    resolved_clock = clock or SystemClock()
    prepare_runtime_directories(settings)

    stores = await anyio.to_thread.run_sync(build_store_bundle_from_settings, settings)
    report_cache = await anyio.to_thread.run_sync(build_report_cache, stores.database)

    redactor = HmacRedactor.from_settings(settings)
    policy = build_scan_policy(settings)
    rule_config = build_rule_config()

    snapshots = SnapshotManager(settings, policy=policy, clock=resolved_clock)
    orphans = await anyio.to_thread.run_sync(snapshots.cleanup_orphans)
    if orphans:
        logger.warning(
            "orphaned snapshot workspaces removed at startup",
            extra={"context": {"count": orphans}},
        )

    if provider_builder is None:
        provider: RepositoryProvider = GitHubProvider(
            settings, snapshots=snapshots, clock=resolved_clock
        )
    else:
        provider = provider_builder(settings, snapshots, resolved_clock)

    secret_engine = GitleaksSecretEngine(
        redactor,
        binary=gitleaks_binary,
        timeout_seconds=float(settings.scan_timeout_seconds),
        work_root=settings.work_dir,
    )
    technology_detector = DefaultTechnologyDetector()
    scanners: tuple[Scanner, ...] = (
        CompletenessScanner(),
        PlatformScanner(),
        PortabilityScanner(redactor),
        SecurityScanner(secret_engine, redactor),
    )
    aggregator = DefaultRiskAggregator()
    score_engine = DefaultScoreEngine()

    ai_advisor = AIAdvisorService.from_settings(
        settings,
        advice_store=stores.ai_advice,
        clock=resolved_clock,
        provider_resolver=ProviderFactory.from_settings(settings),
        redactor=redactor,
    )

    exporters = _build_exporters(settings, stores)

    stack = build_scan_stack(
        settings=settings,
        clock=resolved_clock,
        provider=provider,
        snapshot_access=snapshots,
        # ``SnapshotAccess`` has no inventory method (CONTRACTS §4); BE-02 exposes
        # a callable that matches BE-07's ``InventoryLoader`` protocol exactly.
        inventory_loader=snapshots.inventory_for,
        technology_detector=technology_detector,
        scanners=scanners,
        aggregator=aggregator,
        score_engine=score_engine,
        repository_store=stores.repositories,
        task_store=stores.scan_tasks,
        report_store=stores.reports,
        finding_store=stores.findings,
        report_cache=report_cache,
        ai_advice_store=stores.ai_advice,
        ai_advisor=ai_advisor,
        exporters=exporters,
        # BE-06 exposes ``mark_scanned`` outside the frozen port; the pipeline calls
        # it after a report is committed so ``Repository.last_scanned_at`` is real.
        mark_repository_scanned=stores.repositories.mark_scanned,
        limits=ScanLimits.from_settings(settings),
        policy=policy,
        rule_config=rule_config,
    )

    components = AppComponents(
        settings=settings,
        clock=resolved_clock,
        database=stores.database,
        stores=stores,
        report_cache=report_cache,
        redactor=redactor,
        snapshots=snapshots,
        provider=provider,
        policy=policy,
        rule_config=rule_config,
        technology_detector=technology_detector,
        scanners=scanners,
        secret_engine=secret_engine,
        aggregator=aggregator,
        score_engine=score_engine,
        ai_advisor=ai_advisor,
        exporters=exporters,
        stack=stack,
        built_at=datetime.now(tz=timezone.utc),
    )
    _verify_assembly(components)
    return components


def _build_exporters(
    settings: Settings,
    stores: StoreBundle,
) -> tuple[ReportExporter, ...]:
    """Exporters render the *current* advice of the report being exported."""
    registry = ReportExportRegistry(
        advice_resolver=lambda report: stores.ai_advice.get_latest(report.id, mode=settings.ai_mode)
    )
    return tuple(registry.get_exporter(fmt) for fmt in (ExportFormat.json, ExportFormat.markdown))


def _verify_assembly(components: AppComponents) -> None:
    """Fail fast on a half-wired graph (a missing scanner must not be silent)."""
    registry = components.stack.registry
    missing = registry.missing_categories()
    if missing:
        raise RuntimeError(
            "scan stack is incomplete, missing scanners for: "
            + ", ".join(category.value for category in missing)
        )
    registered = [registration.scanner_id for registration in registry]
    if registered != list(SCANNER_ORDER):
        raise RuntimeError(f"unexpected scanner registration order: {registered}")
    if len(components.exporters) != 2:
        raise RuntimeError("both export formats must be registered")
    if components.stack.reports.supported_formats() != (
        ExportFormat.json,
        ExportFormat.markdown,
    ):
        raise RuntimeError("report service is not wired with both exporters")


def prepare_runtime_directories(settings: Settings) -> None:
    """Create ``WORK_DIR`` and the SQLite parent directory (never deletes)."""
    work_dir = Path(settings.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    database_path = settings.database_path
    if str(database_path) not in {"", ":memory:"}:
        database_path.parent.mkdir(parents=True, exist_ok=True)


__all__ = [
    "SCANNER_ORDER",
    "AppComponents",
    "ProviderBuilder",
    "build_components",
    "prepare_runtime_directories",
]
