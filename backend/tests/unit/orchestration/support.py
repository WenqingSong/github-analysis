"""Deterministic test doubles for the BE-07 orchestration tests.

Nothing here is registered in production; the doubles implement only the frozen
ports. ``CoverageAggregator`` and ``TestScoreEngine`` stand in for BE-05 and are
deliberately small: the pipeline must not contain that logic, so the tests
supply it from the outside.
"""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from uuid import UUID

from app.application.orchestration.assembly import ScanStack, build_scan_stack
from app.application.orchestration.pipeline import ScanSubmission
from app.application.orchestration.runtime import ScanLimits
from app.domain.enums import CoverageStatus, EngineStatus, ExportFormat, RiskCategory, ScanStatus
from app.domain.models.aggregation import AggregationOutcome, ScoreInput
from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report
from app.domain.models.scanning import CoverageContribution, ScannerResult, ScanPolicy
from app.domain.models.scoring import ReadinessScore, ScanCoverage
from app.domain.models.snapshot import RepositorySnapshot
from app.domain.models.task import ScanTask
from app.domain.ports.support import ReportExporter
from tests.factories.builders import (
    COMMIT_SHA,
    FIXED_TIME,
    make_ai_advice,
    make_commit,
    make_coverage,
    make_coverage_contribution,
    make_inventory,
    make_metadata,
    make_repository_ref,
    make_rule_result,
    make_scanner_result,
    make_score,
    make_snapshot,
    make_technology_profile,
    summarize,
)
from tests.fakes.fakes import (
    FakeAIAdviceStore,
    FakeClock,
    FakeReportCache,
    FakeReportStore,
    FakeRepositoryProvider,
    FakeRepositoryStore,
    FakeScanTaskStore,
    FakeTechnologyDetector,
    InMemoryFileReader,
)


# ---------------------------------------------------------------------------
# Snapshot / inventory
# ---------------------------------------------------------------------------
class FakeSnapshotAccess:
    """``SnapshotAccess`` that records the resource timeline."""

    def __init__(
        self,
        reader: InMemoryFileReader | None = None,
        timeline: list[str] | None = None,
    ) -> None:
        self.reader = reader or InMemoryFileReader(
            {
                "README.md": "# Demo\n",
                "requirements.txt": "fastapi==0.115.0\n",
                "app/main.py": "print('hello')\n",
            }
        )
        self.timeline = timeline if timeline is not None else []
        self.released: list[UUID] = []

    def reader_for(self, snapshot: RepositorySnapshot):
        self.timeline.append("reader_for")
        return self.reader

    def release(self, snapshot: RepositorySnapshot) -> None:
        self.timeline.append("release")
        self.released.append(snapshot.snapshot_id)


class FakeInventoryLoader:
    def __init__(self, inventory, timeline: list[str] | None = None) -> None:
        self.inventory = inventory
        self.calls: list[UUID] = []
        self.timeline = timeline if timeline is not None else []

    def __call__(self, snapshot: RepositorySnapshot):
        self.calls.append(snapshot.snapshot_id)
        self.timeline.append("inventory")
        return self.inventory


# ---------------------------------------------------------------------------
# Stores
# ---------------------------------------------------------------------------
class RecordingTaskStore(FakeScanTaskStore):
    """Task store that records every persisted transition."""

    def __init__(self, timeline: list[str] | None = None) -> None:
        super().__init__()
        self.history: list[tuple[ScanStatus, int]] = []
        self.stages: list[ScanStatus] = []
        self.timeline = timeline if timeline is not None else []

    def create(self, task):
        self.stages.append(task.status)
        self.timeline.append(f"task:{task.status.value}")
        return super().create(task)

    def update(self, task):
        self.history.append((task.status, task.progress))
        self.stages.append(task.status)
        self.timeline.append(f"task:{task.status.value}")
        return super().update(task)


class StoreBackedReportCache(FakeReportCache):
    """Cache double that resolves report ids through the report store."""

    def __init__(self, reports) -> None:
        super().__init__()
        self._reports = reports

    def lookup(self, key):
        report_id = self.keys.get(key.to_string())
        if report_id is None:
            return None
        report = self._reports.get(report_id)
        if report is None or not report.is_cacheable:
            return None
        return report

    def store(self, key, report_id) -> None:
        report = self._reports.get(report_id)
        if report is not None and not report.is_cacheable:
            raise ValueError("partial reports must not enter the cache")
        self.keys[key.to_string()] = report_id


# ---------------------------------------------------------------------------
# Aggregation / scoring stand-ins (BE-05 boundary)
# ---------------------------------------------------------------------------
def merge_coverage(
    results: Sequence[ScannerResult],
    *,
    eligible_files: int,
    excluded_files: int,
    total_files: int,
) -> ScanCoverage:
    """Apply the §8.4 identities over the scanner contributions."""
    if not results:
        return make_coverage(
            total_files=total_files,
            excluded_files=excluded_files,
            unscanned_files=eligible_files,
        )
    scanned = min(eligible_files, max(r.coverage.files_scanned for r in results))
    unscanned = max(eligible_files - scanned, 0)
    engine_statuses: dict[str, EngineStatus] = {}
    skipped: dict[str, int] = {}
    limitations: list[str] = []
    for result in results:
        engine_statuses.update(result.coverage.engine_statuses)
        for reason, count in result.coverage.skipped_reasons.items():
            skipped[reason] = max(skipped.get(reason, 0), count)
        limitations.extend(result.coverage.limitations)
    healthy = bool(engine_statuses) and all(
        status is EngineStatus.OK for status in engine_statuses.values()
    )
    status = (
        CoverageStatus.COMPLETE
        if unscanned == 0 and healthy and eligible_files > 0
        else CoverageStatus.PARTIAL
    )
    if status is CoverageStatus.PARTIAL and not limitations:
        limitations.append("coverage incomplete")
    ratio = Decimal(scanned) / Decimal(eligible_files) if eligible_files else Decimal("0")
    return ScanCoverage(
        status=status,
        total_files=total_files,
        eligible_files=eligible_files,
        scanned_files=scanned,
        excluded_files=excluded_files,
        unscanned_files=unscanned,
        coverage_ratio=ratio.quantize(Decimal("0.0001")),
        skipped_reasons=skipped,
        limitations=tuple(dict.fromkeys(limitations)),
        engine_statuses=engine_statuses,
    )


class CoverageAggregator:
    """Minimal BE-05 stand-in: dedupe by fingerprint, merge coverage."""

    aggregator_id = "test-aggregator"
    version = "1.0.0"

    def __init__(self, *, eligible_files: int = 3, excluded_files: int = 1) -> None:
        self.eligible_files = eligible_files
        self.excluded_files = excluded_files
        self.calls: list[int] = []
        self.policies: list[ScanPolicy] = []

    def aggregate(
        self,
        results: Sequence[ScannerResult],
        policy: ScanPolicy,
    ) -> AggregationOutcome:
        self.calls.append(len(results))
        self.policies.append(policy)
        merged: dict[str, object] = {}
        for result in results:
            for finding in result.findings:
                merged.setdefault(finding.fingerprint, finding)
        findings = tuple(merged.values())
        rule_results = tuple(item for result in results for item in result.rule_results)
        coverage = merge_coverage(
            results,
            eligible_files=self.eligible_files,
            excluded_files=self.excluded_files,
            total_files=self.eligible_files + self.excluded_files,
        )
        return AggregationOutcome(
            findings=findings,
            rule_results=rule_results,
            risk_summary=summarize(findings, deduplicated=0),
            coverage=coverage,
        )


class TestScoreEngine:
    """Deterministic score honouring the coverage/applicability contract."""

    engine_id = "test-score-engine"
    version = "1.0.0"

    def __init__(self, *, score: int = 92) -> None:
        self.score_value = score
        self.inputs: list[ScoreInput] = []

    def score(self, score_input: ScoreInput) -> ReadinessScore:
        self.inputs.append(score_input)
        applicable = tuple(
            category for category, applies in score_input.applicability.items() if applies
        )
        if not score_input.coverage.complete:
            return make_score(provisional=True, applicable=applicable)
        return make_score(score=self.score_value, applicable=applicable)


# ---------------------------------------------------------------------------
# Scanners
# ---------------------------------------------------------------------------
class GatedScanner:
    """Scanner that parks inside a worker thread until the test releases it."""

    def __init__(
        self,
        result: ScannerResult | None,
        *,
        gate: threading.Event | None = None,
        on_enter: Callable[[], None] | None = None,
        on_exit: Callable[[], None] | None = None,
        raise_error: Exception | None = None,
        delay_seconds: float = 0.0,
        wait_timeout: float = 10.0,
        timeline: list[str] | None = None,
    ) -> None:
        self.result = result
        self.gate = gate
        self.on_enter = on_enter
        self.on_exit = on_exit
        self.raise_error = raise_error
        self.delay_seconds = delay_seconds
        self.wait_timeout = wait_timeout
        self.timeline = timeline if timeline is not None else []
        self.calls = 0
        self.scanner_id = result.scanner_id if result else "gated"
        self.category = result.category if result else RiskCategory.COMPLETENESS
        self.version = result.scanner_version if result else "1.0.0"
        self._lock = threading.Lock()

    def scan(self, context):
        with self._lock:
            self.calls += 1
        self.timeline.append(f"scan:{self.scanner_id}")
        if self.on_enter is not None:
            self.on_enter()
        context.check_budget()
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        if self.raise_error is not None:
            raise self.raise_error
        if self.gate is not None and not self.gate.wait(timeout=self.wait_timeout):
            context.check_budget()
        context.check_budget()
        if self.result is None:  # pragma: no cover - defensive
            raise AssertionError("GatedScanner needs a result")
        if self.on_exit is not None:
            self.on_exit()
        return self.result


class ConcurrencyProbe:
    """Thread-safe in/peak counter shared by gated scanners."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.current = 0
        self.peak = 0
        self.total = 0

    def enter(self) -> None:
        with self._lock:
            self.current += 1
            self.total += 1
            self.peak = max(self.peak, self.current)

    def leave(self) -> None:
        with self._lock:
            self.current -= 1


# ---------------------------------------------------------------------------
# AI / export collaborators (BE-08 seam)
# ---------------------------------------------------------------------------
class FakeAIAdvisor:
    """Implements ``AIAdvisor.generate`` (the BE-08 service contract).

    Like ``AIAdvisorService`` it persists the advice it returns; the store is
    attached by :func:`build_bundle` when the test did not supply one.
    """

    def __init__(
        self,
        *,
        advice_factory: Callable[[Report], AIAdvice] | None = None,
        error: Exception | None = None,
        store=None,
    ) -> None:
        self.advice_factory = advice_factory or (lambda report: make_ai_advice(report_id=report.id))
        self.error = error
        self.store = store
        self.calls: list[tuple[UUID, bool]] = []

    async def generate(self, report: Report, *, force_regenerate: bool = False) -> AIAdvice:
        self.calls.append((report.id, force_regenerate))
        if self.error is not None:
            raise self.error
        advice = self.advice_factory(report)
        if self.store is not None:
            existing = self.store.get_latest(advice.report_id, mode=advice.provider_mode)
            if existing is None or existing.id != advice.id:
                self.store.save(advice)
        return advice


class IncrementingProvider(FakeRepositoryProvider):
    """Every ``resolve_commit`` returns a new sha, so submissions never merge."""

    def __init__(self) -> None:
        super().__init__(
            ref=make_repository_ref(),
            metadata=make_metadata(),
            commit=make_commit(),
            snapshot=make_snapshot(),
        )
        self._counter = 0

    async def resolve_commit(self, ref, branch):
        self._maybe_fail("resolve_commit")
        self._counter += 1
        return make_commit(sha=f"{self._counter:040x}")


class StubExporter:
    def __init__(
        self,
        fmt: ExportFormat = ExportFormat.json,
        *,
        media_type: str = "application/json",
        prefix: str = "export",
    ) -> None:
        self.exporter_id = f"stub-{fmt.value}"
        self.format = fmt
        self.media_type = media_type
        self.prefix = prefix

    def export(self, report: Report) -> str:
        return f"{self.prefix}:{report.id}"


# ---------------------------------------------------------------------------
# Stack assembly
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class FakeBundle:
    """All fakes used by one test, plus the assembled stack."""

    settings: object
    stack: ScanStack
    clock: FakeClock
    provider: FakeRepositoryProvider
    repository_store: FakeRepositoryStore
    task_store: RecordingTaskStore
    report_store: FakeReportStore
    cache: StoreBackedReportCache
    advisor_store: FakeAIAdviceStore
    snapshot_access: FakeSnapshotAccess
    inventory: object
    inventory_loader: FakeInventoryLoader
    technology_detector: FakeTechnologyDetector
    aggregator: CoverageAggregator
    score_engine: TestScoreEngine
    events: object
    pipeline: object
    executor: object
    orchestrator: object
    reports: object
    advisor: FakeAIAdvisor
    scanners: tuple = ()
    exporters: tuple[ReportExporter, ...] = field(default_factory=tuple)
    timeline: list[str] = field(default_factory=list)

    @property
    def scanner_engine(self):
        return self.pipeline.dependencies.scanner_engine


def build_bundle(
    *,
    settings,
    scanners: Sequence | None = None,
    provider: FakeRepositoryProvider | None = None,
    repository_store: FakeRepositoryStore | None = None,
    task_store: RecordingTaskStore | None = None,
    report_store: FakeReportStore | None = None,
    cache: StoreBackedReportCache | None = None,
    advisor_store: FakeAIAdviceStore | None = None,
    inventory=None,
    technology_detector: FakeTechnologyDetector | None = None,
    snapshot_access: FakeSnapshotAccess | None = None,
    advisor: FakeAIAdvisor | None = None,
    exporters: Sequence[ReportExporter] = (),
    limits: ScanLimits | None = None,
    clock: FakeClock | None = None,
) -> FakeBundle:
    timeline: list[str] = []
    resolved_inventory = inventory or make_inventory()
    resolved_repository_store = repository_store or FakeRepositoryStore()
    resolved_advisor_store = advisor_store or FakeAIAdviceStore()
    resolved_report_store = report_store or FakeReportStore()
    resolved_task_store = task_store or RecordingTaskStore(timeline)
    resolved_cache = cache or StoreBackedReportCache(resolved_report_store)
    resolved_clock = clock or FakeClock()
    resolved_snapshot = snapshot_access or FakeSnapshotAccess(timeline=timeline)
    resolved_provider = provider or FakeRepositoryProvider(
        ref=make_repository_ref(),
        metadata=make_metadata(),
        commit=make_commit(),
        snapshot=make_snapshot(),
    )
    resolved_detector = technology_detector or FakeTechnologyDetector(make_technology_profile())
    resolved_advisor = advisor or FakeAIAdvisor()
    if getattr(resolved_advisor, "store", None) is None:
        resolved_advisor.store = resolved_advisor_store
    if scanners is None:
        results = make_scanner_results(eligible_files=resolved_inventory.eligible_files)
        scanners = [GatedScanner(result, timeline=timeline) for result in results.values()]
    resolved_limits = limits or ScanLimits(
        timeout_seconds=settings.scan_timeout_seconds,
        max_concurrent=settings.scan_max_concurrent,
        max_queued=settings.scan_max_queued,
        heartbeat_seconds=0.05,
        shutdown_grace_seconds=1.0,
        abandon_grace_seconds=2.0,
    )
    aggregator = CoverageAggregator(
        eligible_files=resolved_inventory.eligible_files,
        excluded_files=resolved_inventory.excluded_files,
    )
    score_engine = TestScoreEngine()
    stack = build_scan_stack(
        settings=settings,
        clock=resolved_clock,
        provider=resolved_provider,
        snapshot_access=resolved_snapshot,
        inventory_loader=FakeInventoryLoader(resolved_inventory, timeline),
        technology_detector=resolved_detector,
        scanners=list(scanners),
        aggregator=aggregator,
        score_engine=score_engine,
        repository_store=resolved_repository_store,
        task_store=resolved_task_store,
        report_store=resolved_report_store,
        finding_store=resolved_report_store,
        report_cache=resolved_cache,
        ai_advice_store=resolved_advisor_store,
        ai_advisor=resolved_advisor,
        exporters=exporters,
        limits=resolved_limits,
    )
    return FakeBundle(
        settings=settings,
        stack=stack,
        clock=resolved_clock,
        provider=resolved_provider,
        repository_store=resolved_repository_store,
        task_store=resolved_task_store,
        report_store=resolved_report_store,
        cache=resolved_cache,
        advisor_store=resolved_advisor_store,
        snapshot_access=resolved_snapshot,
        inventory=resolved_inventory,
        inventory_loader=stack.pipeline.dependencies.inventory_loader,
        technology_detector=resolved_detector,
        aggregator=aggregator,
        score_engine=score_engine,
        events=stack.events,
        pipeline=stack.pipeline,
        executor=stack.executor,
        orchestrator=stack.orchestrator,
        reports=stack.reports,
        advisor=resolved_advisor,
        scanners=tuple(scanners),
        exporters=tuple(exporters),
        timeline=timeline,
    )


def seed_queued_task(
    bundle: FakeBundle,
    *,
    commit_sha: str = COMMIT_SHA,
    force_rescan: bool = False,
) -> UUID:
    """Create a QUEUED task plus the in-memory submission the pipeline needs."""
    metadata = make_metadata()
    repository = bundle.repository_store.upsert(metadata)
    task = ScanTask(
        id=uuid.uuid4(),
        repository_id=repository.id,
        commit_sha=commit_sha,
        status=ScanStatus.QUEUED,
        progress=0,
        current_stage=ScanStatus.QUEUED.value,
        created_at=FIXED_TIME,
    )
    bundle.task_store.create(task)
    bundle.pipeline.dependencies.submissions.add(
        task.id,
        ScanSubmission(
            ref=make_repository_ref(),
            metadata=metadata,
            commit=make_commit(sha=commit_sha),
            force_rescan=force_rescan,
        ),
    )
    return task.id


# ---------------------------------------------------------------------------
# Async helpers (no fixed sleeps: poll a condition with a deadline)
# ---------------------------------------------------------------------------
async def wait_until(
    predicate: Callable[[], bool],
    *,
    timeout: float = 5.0,
    interval: float = 0.005,
    message: str = "condition was not met in time",
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(interval)
    raise AssertionError(message)


async def wait_for_status(store, task_id: UUID, statuses, *, timeout: float = 5.0):
    def check() -> bool:
        task = store.get(task_id)
        return task is not None and task.status in statuses

    await wait_until(check, timeout=timeout, message=f"task {task_id} did not reach {statuses}")
    return store.get(task_id)


def make_scanner_results(
    categories: Sequence[RiskCategory] = tuple(RiskCategory),
    *,
    eligible_files: int = 3,
    findings: dict[RiskCategory, tuple] | None = None,
) -> dict[RiskCategory, ScannerResult]:
    """One successful ScannerResult per category with matching coverage."""
    results: dict[RiskCategory, ScannerResult] = {}
    for category in categories:
        results[category] = make_scanner_result(
            scanner_id=f"{category.value.lower()}-scanner",
            category=category,
            findings=(findings or {}).get(category, ()),
            rule_results=(
                make_rule_result(
                    rule_id=f"{category.value}-RULE-001",
                    category=category,
                ),
            ),
            coverage=make_coverage_contribution(
                files_considered=eligible_files,
                files_scanned=eligible_files,
                files_unscanned=0,
                engine_statuses={f"{category.value.lower()}-engine": EngineStatus.OK},
            ),
        )
    return results


def make_partial_result(
    category: RiskCategory = RiskCategory.PORTABILITY,
    *,
    eligible_files: int = 3,
    engine: str = "builtin",
) -> ScannerResult:
    """A degraded scanner: nothing scanned, engine unhealthy."""
    return make_scanner_result(
        scanner_id=f"partial-{category.value.lower()}",
        category=category,
        coverage=CoverageContribution(
            files_considered=eligible_files,
            files_scanned=0,
            files_excluded=0,
            files_unscanned=eligible_files,
            skipped_reasons={"ENGINE_UNAVAILABLE": eligible_files},
            limitations=("engine unavailable",),
            engine_statuses={engine: EngineStatus.UNAVAILABLE},
        ),
    )


__all__ = [
    "ConcurrencyProbe",
    "CoverageAggregator",
    "FakeAIAdvisor",
    "FakeBundle",
    "FakeInventoryLoader",
    "FakeSnapshotAccess",
    "GatedScanner",
    "IncrementingProvider",
    "RecordingTaskStore",
    "StoreBackedReportCache",
    "StubExporter",
    "TestScoreEngine",
    "build_bundle",
    "make_partial_result",
    "make_scanner_results",
    "merge_coverage",
    "seed_queued_task",
    "wait_for_status",
    "wait_until",
]
