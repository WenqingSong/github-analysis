"""Scanner engine: runs the registered scanners for one scan context.

Responsibilities:

* execute every selected :class:`~app.domain.ports.Scanner` through a controlled
  boundary (worker thread by default, killable process when the registration
  declares a ``process_factory``);
* enforce the shared deadline / cancellation token before and between scanners;
* convert an exploding scanner into an explicit ``ScannerResult(status=failed)``
  so coverage degrades instead of the whole scan disappearing;
* never compute findings or scores itself.

The engine does not decide whether a degraded scan becomes ``PARTIAL``: that is
the aggregator's coverage decision, driven by the ``CoverageContribution`` each
scanner reports.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import TypeVar

from app.application.orchestration.execution import (
    ProcessBoundary,
    ProcessOutcome,
    ThreadTracker,
    call_sync,
)
from app.application.orchestration.rule_registry import RuleRegistry, ScannerRegistration
from app.core.logging import redact_text
from app.domain.enums import DiagnosticLevel, EngineStatus, ScannerStatus
from app.domain.models.scanning import (
    CancellationToken,
    CoverageContribution,
    Diagnostic,
    ScanCancelledError,
    ScanContext,
    ScanDeadlineExceededError,
    ScannerResult,
)

T = TypeVar("T")

logger = logging.getLogger("repolens.orchestration.scanner_engine")

#: ``ScanCoverage.skipped_reasons`` vocabulary (CONTRACTS.md §8.4).
SKIPPED_ENGINE_UNAVAILABLE = "ENGINE_UNAVAILABLE"
SKIPPED_DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"

ProgressCallback = Callable[["ScannerExecution", int, int], Awaitable[None]]


class ScannerInvocationError(RuntimeError):
    """A scanner could not be executed at all (process boundary failure)."""


def _is_scan_signal(error_type: str | None, name: str) -> bool:
    """Match a child error by class name (the child sends ``module.Class``)."""
    return bool(error_type) and error_type.rsplit(".", 1)[-1] == name


@dataclass(frozen=True, slots=True)
class ScannerExecution:
    """One scanner invocation plus its (possibly degraded) result."""

    scanner_id: str
    category: str
    result: ScannerResult
    duration_ms: float
    error: str | None = None

    @property
    def failed(self) -> bool:
        return self.result.status is ScannerStatus.failed


@dataclass(frozen=True, slots=True)
class ScannerEngineOutcome:
    """All scanner executions of one scan."""

    executions: tuple[ScannerExecution, ...]

    @property
    def results(self) -> tuple[ScannerResult, ...]:
        return tuple(execution.result for execution in self.executions)

    @property
    def failures(self) -> tuple[ScannerExecution, ...]:
        return tuple(execution for execution in self.executions if execution.failed)

    @property
    def usable_results(self) -> tuple[ScannerResult, ...]:
        return tuple(result for result in self.results if result.is_usable)

    @property
    def all_failed(self) -> bool:
        return bool(self.executions) and all(execution.failed for execution in self.executions)

    @property
    def scanner_ids(self) -> tuple[str, ...]:
        return tuple(execution.scanner_id for execution in self.executions)


class ScannerEngine:
    """Executes the scanners of a :class:`RuleRegistry`."""

    def __init__(
        self,
        registry: RuleRegistry,
        *,
        process_boundary: ProcessBoundary | None = None,
    ) -> None:
        self._registry = registry
        self._process_boundary = process_boundary or ProcessBoundary()

    @property
    def registry(self) -> RuleRegistry:
        return self._registry

    async def run(
        self,
        context: ScanContext,
        *,
        on_progress: ProgressCallback | None = None,
        tracker: ThreadTracker | None = None,
    ) -> ScannerEngineOutcome:
        registrations = self._registry.select(context.rule_config)
        executions: list[ScannerExecution] = []
        total = len(registrations)
        for index, registration in enumerate(registrations, start=1):
            context.check_budget()
            execution = await self._run_one(registration, context, tracker)
            executions.append(execution)
            if on_progress is not None:
                await on_progress(execution, index, total)
        return ScannerEngineOutcome(executions=tuple(executions))

    # --- internal ---------------------------------------------------------
    async def _run_one(
        self,
        registration: ScannerRegistration,
        context: ScanContext,
        tracker: ThreadTracker | None = None,
    ) -> ScannerExecution:
        started = time.monotonic()
        try:
            result = await self._invoke(registration, context, tracker)
        except (ScanCancelledError, ScanDeadlineExceededError):
            raise
        except Exception as exc:
            duration = (time.monotonic() - started) * 1000.0
            logger.warning(
                "scanner failed",
                extra={
                    "context": {
                        "scanner_id": registration.scanner_id,
                        "error": type(exc).__name__,
                    }
                },
            )
            return ScannerExecution(
                scanner_id=registration.scanner_id,
                category=registration.category.value,
                result=self._degraded_result(registration, context, exc, duration),
                duration_ms=duration,
                error=f"{type(exc).__name__}: {exc}"[:500],
            )

        duration = (time.monotonic() - started) * 1000.0
        if not isinstance(result, ScannerResult):
            return ScannerExecution(
                scanner_id=registration.scanner_id,
                category=registration.category.value,
                result=self._degraded_result(
                    registration,
                    context,
                    TypeError("scanner returned a non-ScannerResult value"),
                    duration,
                ),
                duration_ms=duration,
                error="invalid scanner return type",
            )
        if result.category is not registration.category:
            return ScannerExecution(
                scanner_id=registration.scanner_id,
                category=registration.category.value,
                result=self._degraded_result(
                    registration,
                    context,
                    ValueError(
                        f"scanner declared {registration.category.value} "
                        f"but returned {result.category.value}"
                    ),
                    duration,
                ),
                duration_ms=duration,
                error="scanner category mismatch",
            )
        return ScannerExecution(
            scanner_id=registration.scanner_id,
            category=registration.category.value,
            result=result,
            duration_ms=duration,
        )

    async def _invoke(
        self,
        registration: ScannerRegistration,
        context: ScanContext,
        tracker: ThreadTracker | None = None,
    ) -> ScannerResult:
        factory = registration.process_factory
        if factory is None:
            return await call_sync(registration.scanner.scan, context, tracker=tracker)
        outcome = await self._run_isolated(factory, registration, context)
        if outcome.killed:
            # The child was terminated: distinguish "stop now" from "too slow".
            context.cancellation.raise_if_cancelled()
            raise ScanDeadlineExceededError(
                f"scanner {registration.scanner_id} exceeded the scan deadline"
            )
        if not outcome.ok:
            # A child error must keep its scan semantics: a cooperative
            # cancellation/timeout raised inside the child is not a degraded
            # scanner, it is the end of the scan (CONTRACTS §6.4).
            if _is_scan_signal(outcome.error_type, "ScanCancelledError"):
                context.cancellation.raise_if_cancelled()
                raise ScanCancelledError(outcome.error or "cancelled")
            if _is_scan_signal(outcome.error_type, "ScanDeadlineExceededError"):
                raise ScanDeadlineExceededError(outcome.error or "scan deadline exceeded")
            raise ScannerInvocationError(outcome.error or "process isolation failed")
        return outcome.value

    async def _run_isolated(
        self,
        process_factory: str,
        registration: ScannerRegistration,
        context: ScanContext,
    ) -> ProcessOutcome:
        remaining = context.remaining_seconds()
        if remaining <= 0:
            raise ScanDeadlineExceededError(f"no budget left for scanner {registration.scanner_id}")
        return await self._process_boundary.run(
            process_factory,
            (self._isolated_context(context),),
            timeout=remaining,
            cancellation=context.cancellation,
        )

    @staticmethod
    def _isolated_context(context: ScanContext) -> ScanContext:
        """Context handed to a child process.

        The cancellation token holds a ``threading.Event`` and is not picklable;
        the child gets a fresh token because cancellation is expressed by killing
        the child, not by cooperating with it.
        """
        return replace(
            context,
            cancellation=CancellationToken(),
            deadline_monotonic=time.monotonic() + max(context.remaining_seconds(), 0.0),
        )

    @staticmethod
    def _degraded_result(
        registration: ScannerRegistration,
        context: ScanContext,
        exc: BaseException,
        duration_ms: float,
    ) -> ScannerResult:
        considered = context.inventory.eligible_files
        message = redact_text(f"{type(exc).__name__}: {exc}")[:500] or "scanner failed"
        return ScannerResult(
            scanner_id=registration.scanner_id,
            scanner_version=registration.version,
            category=registration.category,
            status=ScannerStatus.failed,
            findings=(),
            rule_results=(),
            coverage=CoverageContribution(
                files_considered=considered,
                files_scanned=0,
                files_excluded=0,
                files_unscanned=considered,
                skipped_reasons={SKIPPED_ENGINE_UNAVAILABLE: considered} if considered else {},
                limitations=(f"scanner {registration.scanner_id} did not complete",),
                engine_statuses={registration.scanner_id: EngineStatus.FAILED},
            ),
            diagnostics=(
                Diagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="SCANNER_EXECUTION_FAILED",
                    message=message,
                ),
            ),
            duration_ms=duration_ms,
        )


__all__ = [
    "SKIPPED_DEADLINE_EXCEEDED",
    "SKIPPED_ENGINE_UNAVAILABLE",
    "ScannerEngine",
    "ScannerEngineOutcome",
    "ScannerExecution",
    "ScannerInvocationError",
]
