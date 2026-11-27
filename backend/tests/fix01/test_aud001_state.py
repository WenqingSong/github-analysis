"""BE-AUD-001 — terminal state invariants around the deadline watchdog.

These are in-memory checks on the pipeline itself: the watchdog writes ``FAILED``
at the deadline, and neither a stale stage copy nor a late terminal writer may
change that afterwards.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from app.application.orchestration.pipeline import ExecutionHandle
from app.core.errors import ErrorCode
from app.domain.enums import ScanStatus
from app.domain.models.scanning import (
    CancellationToken,
    ScanCancelledError,
    ScanDeadlineExceededError,
)
from tests.unit.orchestration.support import build_bundle, seed_queued_task

pytestmark = pytest.mark.unit


async def test_late_stage_write_cannot_resurrect_a_timed_out_task(settings):
    bundle = build_bundle(settings=settings)
    task_id = seed_queued_task(bundle)
    pipeline = bundle.pipeline

    await pipeline._write_terminal(
        task_id,
        status=ScanStatus.FAILED,
        error_code=ErrorCode.SCAN_TIMEOUT,
        message="deadline",
    )
    stored = bundle.task_store.get(task_id)
    assert stored is not None and stored.status is ScanStatus.FAILED

    with pytest.raises(ScanCancelledError):
        await pipeline._advance(stored, ScanStatus.SCANNING, progress=60)

    # A late terminal writer is a no-op as well: the first terminal state wins.
    await pipeline._write_terminal(task_id, status=ScanStatus.COMPLETED, report_id=uuid4())
    final = bundle.task_store.get(task_id)
    assert final.status is ScanStatus.FAILED
    assert final.error_code == ErrorCode.SCAN_TIMEOUT.value
    assert final.report_id is None
    assert bundle.report_store.reports == {}


def test_deadline_wins_over_a_concurrent_cancellation() -> None:
    """The watchdog's token must not turn ``SCAN_TIMEOUT`` into ``CANCELLED``."""
    handle = ExecutionHandle(
        task_id=uuid4(),
        cancellation=CancellationToken(),
        deadline_monotonic=0.0,  # already exhausted
    )
    with pytest.raises(ScanDeadlineExceededError):
        handle.check()

    # The watchdog cancels the token as well; the deadline still wins.
    handle.mark_deadline_exceeded()
    assert handle.cancellation.is_cancelled
    with pytest.raises(ScanDeadlineExceededError):
        handle.check()
