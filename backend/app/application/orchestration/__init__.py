"""Scan orchestration (BE-07).

Public entry points:

* :class:`ScanOrchestrator` — admission control, merging, caching, lifecycle;
* :class:`DefaultScanPipeline` — the :class:`~app.domain.ports.ScanPipeline`
  implementation;
* :class:`ScannerEngine` + :class:`RuleRegistry` — execution of the registered
  scanners;
* :class:`TaskExecutor` — bounded in-process task queue;
* :class:`EventBus` — SSE fan-out;
* :func:`build_scan_stack` — one-call assembly for BE-09.
"""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.application.orchestration.assembly import ScanStack, build_scan_stack

from app.application.orchestration.event_bus import (
    EventBus,
    EventSubscription,
    ScanEventPublisher,
)
from app.application.orchestration.execution import ProcessBoundary, call_sync
from app.application.orchestration.orchestrator import (
    AcceptedScan,
    OrchestratorDependencies,
    ScanOrchestrator,
    StartupReport,
)
from app.application.orchestration.pipeline import (
    Completion,
    DefaultScanPipeline,
    ExecutionHandle,
    InventoryLoader,
    PipelineDependencies,
    ScanSubmission,
    SubmissionRegistry,
    applicability_for,
)
from app.application.orchestration.rule_registry import RuleRegistry, ScannerRegistration
from app.application.orchestration.runtime import (
    ScanLimits,
    build_rule_config,
    build_scan_policy,
)
from app.application.orchestration.scanner_engine import (
    ScannerEngine,
    ScannerEngineOutcome,
    ScannerExecution,
)
from app.application.orchestration.state_machine import (
    TransitionError,
    apply_update,
    ensure_transition,
    event_for_status,
    resolve_progress,
)
from app.application.orchestration.task_executor import ScanQueueFullError, TaskExecutor

_LAZY_EXPORTS = frozenset({"ScanStack", "build_scan_stack"})


def __getattr__(name: str) -> Any:
    """Resolve the assembly exports lazily.

    ``assembly`` imports :mod:`app.application.services.report_service`, which
    itself needs :func:`app.application.orchestration.execution.call_sync`.
    Importing any orchestration submodule executes this package first, so an
    eager ``assembly`` import would create a cycle whenever ``services`` is
    imported first (BE-08 does exactly that). Keeping the assembly import lazy
    makes both import orders valid without changing the public surface.
    """
    if name in _LAZY_EXPORTS:
        from app.application.orchestration.assembly import ScanStack, build_scan_stack

        return {"ScanStack": ScanStack, "build_scan_stack": build_scan_stack}[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AcceptedScan",
    "Completion",
    "DefaultScanPipeline",
    "EventBus",
    "EventSubscription",
    "ExecutionHandle",
    "InventoryLoader",
    "OrchestratorDependencies",
    "PipelineDependencies",
    "ProcessBoundary",
    "RuleRegistry",
    "ScanEventPublisher",
    "ScanLimits",
    "ScanOrchestrator",
    "ScanQueueFullError",
    "ScanStack",
    "ScanSubmission",
    "ScannerEngine",
    "ScannerEngineOutcome",
    "ScannerExecution",
    "ScannerRegistration",
    "StartupReport",
    "SubmissionRegistry",
    "TaskExecutor",
    "TransitionError",
    "applicability_for",
    "apply_update",
    "build_rule_config",
    "build_scan_policy",
    "build_scan_stack",
    "call_sync",
    "ensure_transition",
    "event_for_status",
    "resolve_progress",
]
