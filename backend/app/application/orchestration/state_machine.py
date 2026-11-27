"""Scan task state machine.

Implements the frozen lifecycle from CONTRACTS.md §3.7:

``QUEUED`` -> ``FETCHING`` -> ``INDEXING`` -> ``SCANNING`` -> ``SCORING``
-> ``GENERATING_REPORT`` -> ``COMPLETED`` / ``PARTIAL``

Terminal statuses are irreversible; progress is monotonic; ``FAILED`` and
``CANCELLED`` may be reached from any non-terminal stage. The only place that
writes a terminal task state is :meth:`DefaultScanPipeline._finish`.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from app.domain.enums import TERMINAL_SCAN_STATUSES, ScanEventType, ScanStatus
from app.domain.models.task import ScanTask

#: Legal transitions. Anything not listed is a programming error and raises.
ALLOWED_TRANSITIONS: Mapping[ScanStatus, frozenset[ScanStatus]] = MappingProxyType(
    {
        ScanStatus.QUEUED: frozenset(
            {ScanStatus.FETCHING, ScanStatus.FAILED, ScanStatus.CANCELLED}
        ),
        ScanStatus.FETCHING: frozenset(
            {ScanStatus.INDEXING, ScanStatus.FAILED, ScanStatus.CANCELLED}
        ),
        ScanStatus.INDEXING: frozenset(
            {ScanStatus.SCANNING, ScanStatus.FAILED, ScanStatus.CANCELLED}
        ),
        ScanStatus.SCANNING: frozenset(
            {ScanStatus.SCORING, ScanStatus.FAILED, ScanStatus.CANCELLED}
        ),
        ScanStatus.SCORING: frozenset(
            {ScanStatus.GENERATING_REPORT, ScanStatus.FAILED, ScanStatus.CANCELLED}
        ),
        ScanStatus.GENERATING_REPORT: frozenset(
            {
                ScanStatus.COMPLETED,
                ScanStatus.PARTIAL,
                ScanStatus.FAILED,
                ScanStatus.CANCELLED,
            }
        ),
        ScanStatus.COMPLETED: frozenset(),
        ScanStatus.PARTIAL: frozenset(),
        ScanStatus.FAILED: frozenset(),
        ScanStatus.CANCELLED: frozenset(),
    }
)

#: Progress floor per status. Requests can only ever move progress forward.
BASE_PROGRESS: Mapping[ScanStatus, int] = MappingProxyType(
    {
        ScanStatus.QUEUED: 0,
        ScanStatus.FETCHING: 5,
        ScanStatus.INDEXING: 20,
        ScanStatus.SCANNING: 30,
        ScanStatus.SCORING: 80,
        ScanStatus.GENERATING_REPORT: 90,
        ScanStatus.COMPLETED: 100,
        ScanStatus.PARTIAL: 100,
        ScanStatus.FAILED: 0,
        ScanStatus.CANCELLED: 0,
    }
)

_EVENT_BY_STATUS: Mapping[ScanStatus, ScanEventType] = MappingProxyType(
    {
        ScanStatus.QUEUED: ScanEventType.PROGRESS,
        ScanStatus.FETCHING: ScanEventType.PROGRESS,
        ScanStatus.INDEXING: ScanEventType.PROGRESS,
        ScanStatus.SCANNING: ScanEventType.PROGRESS,
        ScanStatus.SCORING: ScanEventType.PROGRESS,
        ScanStatus.GENERATING_REPORT: ScanEventType.PROGRESS,
        ScanStatus.COMPLETED: ScanEventType.COMPLETED,
        ScanStatus.PARTIAL: ScanEventType.PARTIAL,
        ScanStatus.FAILED: ScanEventType.FAILED,
        ScanStatus.CANCELLED: ScanEventType.CANCELLED,
    }
)


class TransitionError(ValueError):
    """Raised when a caller attempts an illegal state transition."""


def is_terminal(status: ScanStatus) -> bool:
    return status in TERMINAL_SCAN_STATUSES


def ensure_transition(current: ScanStatus, target: ScanStatus) -> None:
    """Validate ``current -> target`` or raise :class:`TransitionError`."""
    if current is target:
        return
    if is_terminal(current):
        raise TransitionError(f"{current.value} is terminal and cannot become {target.value}")
    allowed = ALLOWED_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise TransitionError(f"illegal scan transition {current.value} -> {target.value}")


def resolve_progress(current_progress: int, target: ScanStatus, requested: int | None) -> int:
    """Return a progress value that never moves backwards."""
    floor = BASE_PROGRESS[target]
    candidate = floor if requested is None else requested
    return max(current_progress, candidate, floor)


def event_for_status(status: ScanStatus) -> ScanEventType:
    return _EVENT_BY_STATUS[status]


def apply_update(task: ScanTask, /, **changes: object) -> ScanTask:
    """Return a revalidated copy of ``task`` with ``changes`` applied.

    ``model_copy`` would bypass validation; the whole point of the state machine
    is that every written task satisfies the frozen invariants, so the payload
    is re-validated through the public model constructor.
    """
    payload = task.model_dump()
    payload.update(changes)
    return ScanTask(**payload)


__all__ = [
    "ALLOWED_TRANSITIONS",
    "BASE_PROGRESS",
    "TransitionError",
    "apply_update",
    "ensure_transition",
    "event_for_status",
    "is_terminal",
    "resolve_progress",
]
