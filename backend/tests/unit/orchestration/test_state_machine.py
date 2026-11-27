"""State machine: transitions, progress monotonicity and event mapping."""

from __future__ import annotations

import itertools

import pytest
from pydantic import ValidationError

from app.application.orchestration.state_machine import (
    BASE_PROGRESS,
    TransitionError,
    apply_update,
    ensure_transition,
    event_for_status,
    resolve_progress,
)
from app.domain.enums import ScanEventType, ScanStatus
from tests.factories.builders import make_scan_task

HAPPY_PATH = (
    ScanStatus.QUEUED,
    ScanStatus.FETCHING,
    ScanStatus.INDEXING,
    ScanStatus.SCANNING,
    ScanStatus.SCORING,
    ScanStatus.GENERATING_REPORT,
    ScanStatus.COMPLETED,
)

TERMINAL = (
    ScanStatus.COMPLETED,
    ScanStatus.PARTIAL,
    ScanStatus.FAILED,
    ScanStatus.CANCELLED,
)


@pytest.mark.unit
def test_happy_path_transitions_are_allowed() -> None:
    for current, target in itertools.pairwise(HAPPY_PATH):
        ensure_transition(current, target)


@pytest.mark.unit
@pytest.mark.parametrize("terminal", TERMINAL)
@pytest.mark.parametrize("target", list(ScanStatus))
def test_terminal_statuses_are_irreversible(terminal: ScanStatus, target: ScanStatus) -> None:
    if target is terminal:
        ensure_transition(terminal, target)
        return
    with pytest.raises(TransitionError):
        ensure_transition(terminal, target)


@pytest.mark.unit
def test_stage_cannot_be_skipped() -> None:
    with pytest.raises(TransitionError):
        ensure_transition(ScanStatus.QUEUED, ScanStatus.SCANNING)
    with pytest.raises(TransitionError):
        ensure_transition(ScanStatus.FETCHING, ScanStatus.SCORING)


@pytest.mark.unit
@pytest.mark.parametrize("status", list(ScanStatus))
def test_any_active_status_may_fail_or_cancel(status: ScanStatus) -> None:
    if status in TERMINAL:
        return
    ensure_transition(status, ScanStatus.FAILED)
    ensure_transition(status, ScanStatus.CANCELLED)


@pytest.mark.unit
def test_progress_is_monotonic() -> None:
    progress = 0
    for status in HAPPY_PATH:
        progress = resolve_progress(progress, status, None)
        assert progress >= BASE_PROGRESS[status]
    assert progress == 100
    # A late, smaller request never moves progress backwards.
    assert resolve_progress(70, ScanStatus.SCORING, 10) == 80
    assert resolve_progress(95, ScanStatus.GENERATING_REPORT, None) == 95


@pytest.mark.unit
def test_terminal_failure_keeps_current_progress() -> None:
    assert resolve_progress(45, ScanStatus.FAILED, None) == 45
    assert resolve_progress(45, ScanStatus.CANCELLED, None) == 45


@pytest.mark.unit
def test_event_mapping() -> None:
    assert event_for_status(ScanStatus.COMPLETED) is ScanEventType.COMPLETED
    assert event_for_status(ScanStatus.PARTIAL) is ScanEventType.PARTIAL
    assert event_for_status(ScanStatus.FAILED) is ScanEventType.FAILED
    assert event_for_status(ScanStatus.CANCELLED) is ScanEventType.CANCELLED
    assert event_for_status(ScanStatus.SCANNING) is ScanEventType.PROGRESS


@pytest.mark.unit
def test_apply_update_revalidates_the_model() -> None:
    task = make_scan_task(status=ScanStatus.SCANNING)
    updated = apply_update(task, progress=40, current_stage="scanning:security")
    assert updated.progress == 40
    # COMPLETED without report_id violates the frozen model, so the machine
    # cannot write an inconsistent terminal state.
    with pytest.raises(ValidationError):
        apply_update(task, status=ScanStatus.COMPLETED)


@pytest.mark.unit
def test_apply_update_keeps_identity() -> None:
    task = make_scan_task(status=ScanStatus.SCANNING)
    updated = apply_update(task, progress=50)
    assert updated.id == task.id
    assert updated.created_at == task.created_at
    assert updated.started_at == task.started_at
