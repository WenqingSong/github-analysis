"""Scanner engine: execution, degradation, budget and isolation wiring."""

from __future__ import annotations

import pytest

from app.application.orchestration.execution import ProcessOutcome
from app.application.orchestration.rule_registry import RuleRegistry
from app.application.orchestration.scanner_engine import ScannerEngine
from app.domain.enums import RiskCategory, ScannerStatus
from app.domain.models.scanning import (
    CancellationToken,
    ScanCancelledError,
    ScanDeadlineExceededError,
)
from tests.factories.builders import make_rule_config, make_scan_context, make_scanner_result
from tests.fakes.fakes import FakeScanner
from tests.unit.orchestration.support import make_scanner_results

PROC_TARGET = "tests.unit.orchestration._proc_targets:echo"


class StubBoundary:
    """Process boundary double: returns a canned outcome, records the call."""

    def __init__(self, outcome: ProcessOutcome) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str, float]] = []

    async def run(self, target, args=(), *, timeout, cancellation=None):
        self.calls.append((target, timeout))
        return self.outcome


class CapturingBoundary(StubBoundary):
    def __init__(self) -> None:
        super().__init__(ProcessOutcome(ok=True, value=make_scanner_result()))
        self.arguments: tuple = ()

    async def run(self, target, args=(), *, timeout, cancellation=None):
        self.arguments = args
        return self.outcome


class LyingScanner:
    """Declares one category but returns a result of another."""

    scanner_id = "liar"
    category = RiskCategory.SECURITY
    version = "1.0.0"

    def __init__(self, result) -> None:
        self.result = result

    def scan(self, context):
        context.check_budget()
        return self.result


def _registry(results) -> RuleRegistry:
    registry = RuleRegistry()
    for result in results:
        registry.register(FakeScanner(result))
    return registry


@pytest.mark.unit
async def test_engine_runs_every_registered_scanner_in_order() -> None:
    results = make_scanner_results()
    registry = RuleRegistry()
    scanners = []
    for result in results.values():
        scanner = FakeScanner(result)
        scanners.append(scanner)
        registry.register(scanner)

    engine = ScannerEngine(registry)
    context = make_scan_context()
    progress: list[tuple[str, int, int]] = []

    async def on_progress(execution, index, total):
        progress.append((execution.scanner_id, index, total))

    outcome = await engine.run(context, on_progress=on_progress)

    expected_ids = [f"{category.value.lower()}-scanner" for category in results]
    assert [execution.scanner_id for execution in outcome.executions] == expected_ids
    assert all(execution.result.status is ScannerStatus.success for execution in outcome.executions)
    assert not outcome.all_failed
    assert [entry[0] for entry in progress] == [
        execution.scanner_id for execution in outcome.executions
    ]
    assert [entry[1] for entry in progress] == [1, 2, 3, 4]
    assert all(entry[2] == 4 for entry in progress)
    assert all(scanner.calls == 1 for scanner in scanners)


@pytest.mark.unit
async def test_engine_degrades_an_exploding_scanner() -> None:
    good = make_scanner_result(scanner_id="completeness", category=RiskCategory.COMPLETENESS)
    registry = RuleRegistry()
    registry.register(FakeScanner(good))
    registry.register(
        FakeScanner(
            make_scanner_result(scanner_id="security", category=RiskCategory.SECURITY),
            raise_error=RuntimeError("detector exploded"),
        )
    )

    outcome = await ScannerEngine(registry).run(make_scan_context())

    assert len(outcome.executions) == 2
    degraded = outcome.executions[1]
    assert degraded.failed
    assert degraded.result.status is ScannerStatus.failed
    assert degraded.result.findings == ()
    assert degraded.result.coverage.files_scanned == 0
    assert degraded.result.coverage.files_unscanned == degraded.result.coverage.files_considered
    assert degraded.result.coverage.skipped_reasons == {
        "ENGINE_UNAVAILABLE": degraded.result.coverage.files_considered
    }
    assert degraded.result.coverage.engine_statuses == {"security": "FAILED"}
    assert "detector exploded" in (degraded.error or "")


@pytest.mark.unit
async def test_engine_degrades_when_a_scanner_lies_about_its_category() -> None:
    registry = RuleRegistry()
    registry.register(
        LyingScanner(make_scanner_result(scanner_id="liar", category=RiskCategory.PLATFORM))
    )

    outcome = await ScannerEngine(registry).run(make_scan_context())

    assert outcome.executions[0].failed
    assert outcome.executions[0].error == "scanner category mismatch"


@pytest.mark.unit
async def test_engine_reports_all_failed_only_when_everything_failed() -> None:
    registry = RuleRegistry()
    for category in RiskCategory:
        registry.register(
            FakeScanner(
                make_scanner_result(scanner_id=f"{category.value.lower()}", category=category),
                raise_error=ValueError("nope"),
            )
        )

    outcome = await ScannerEngine(registry).run(make_scan_context())
    assert outcome.all_failed
    assert len(outcome.failures) == 4
    assert outcome.usable_results == ()


@pytest.mark.unit
async def test_engine_stops_before_a_cancelled_scan() -> None:
    results = make_scanner_results()
    registry = _registry(results.values())
    context = make_scan_context()
    context.cancellation.cancel("client aborted")

    with pytest.raises(ScanCancelledError):
        await ScannerEngine(registry).run(context)


@pytest.mark.unit
async def test_engine_stops_when_the_deadline_expired() -> None:
    results = make_scanner_results()
    registry = _registry(results.values())
    context = make_scan_context(deadline_seconds=-1.0)

    with pytest.raises(ScanDeadlineExceededError):
        await ScannerEngine(registry).run(context)


@pytest.mark.unit
async def test_engine_honours_registry_selection() -> None:
    results = make_scanner_results()
    registry = _registry(results.values())
    context = make_scan_context(rule_config=make_rule_config(disabled_rules=("security-scanner",)))

    outcome = await ScannerEngine(registry).run(context)

    assert "security-scanner" not in outcome.scanner_ids
    assert len(outcome.executions) == 3


@pytest.mark.unit
async def test_process_isolated_scanner_uses_the_boundary() -> None:
    boundary = StubBoundary(ProcessOutcome(ok=True, value=make_scanner_result()))
    registry = RuleRegistry()
    registry.register(
        FakeScanner(make_scanner_result(scanner_id="isolated")),
        process_factory=PROC_TARGET,
    )

    outcome = await ScannerEngine(registry, process_boundary=boundary).run(
        make_scan_context(deadline_seconds=30)
    )

    assert len(boundary.calls) == 1
    assert boundary.calls[0][0] == PROC_TARGET
    assert 0 < boundary.calls[0][1] <= 30
    assert outcome.executions[0].failed is False


@pytest.mark.unit
async def test_process_isolated_scanner_maps_a_kill_to_deadline_exceeded() -> None:
    boundary = StubBoundary(ProcessOutcome(ok=False, killed=True, error="deadline exceeded"))
    registry = RuleRegistry()
    registry.register(
        FakeScanner(make_scanner_result(scanner_id="isolated")),
        process_factory=PROC_TARGET,
    )

    with pytest.raises(ScanDeadlineExceededError):
        await ScannerEngine(registry, process_boundary=boundary).run(make_scan_context())


@pytest.mark.unit
async def test_process_isolated_cancellation_is_reported_as_cancellation() -> None:
    boundary = StubBoundary(ProcessOutcome(ok=False, killed=True, error="cancelled"))
    registry = RuleRegistry()
    registry.register(
        FakeScanner(make_scanner_result(scanner_id="isolated")),
        process_factory=PROC_TARGET,
    )
    context = make_scan_context()
    context.cancellation.cancel("stop now")

    with pytest.raises(ScanCancelledError):
        await ScannerEngine(registry, process_boundary=boundary).run(context)


@pytest.mark.unit
async def test_process_isolated_child_gets_a_picklable_context() -> None:
    boundary = CapturingBoundary()
    registry = RuleRegistry()
    registry.register(
        FakeScanner(make_scanner_result(scanner_id="isolated")),
        process_factory=PROC_TARGET,
    )
    context = make_scan_context()
    await ScannerEngine(registry, process_boundary=boundary).run(context)

    child_context = boundary.arguments[0]
    assert isinstance(child_context.cancellation, CancellationToken)
    assert child_context.cancellation is not context.cancellation
    assert child_context.cancellation.is_cancelled is False
    assert child_context.task_id == context.task_id
