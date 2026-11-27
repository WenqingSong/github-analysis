"""Scan task persistence, frozen state machine and startup recovery (checks 2, 16)."""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from app.core.errors import ErrorCode
from app.domain.enums import ScanStatus
from app.domain.models.task import ScanTask
from app.infrastructure.persistence import (
    Database,
    IllegalTaskTransitionError,
    PersistenceIntegrityError,
    SqlScanTaskStore,
    TaskAlreadyExistsError,
    TaskNotFoundError,
)
from tests.factories.builders import COMMIT_SHA, FIXED_TIME, SECONDARY_SHA
from tests.integration.persistence.helpers import queued_task

pytestmark = pytest.mark.integration

STARTED = FIXED_TIME + timedelta(seconds=1)


def transition(task: ScanTask, **changes: object) -> ScanTask:
    """Build a new validated task state (never ``model_copy`` bypass)."""
    payload = task.model_dump(mode="python")
    payload.update(changes)
    return ScanTask.model_validate(payload)


def test_create_and_get_round_trip(task_store: SqlScanTaskStore, queued: ScanTask) -> None:
    stored = task_store.get(queued.id)
    assert stored == queued
    assert stored is not None
    assert stored.status is ScanStatus.QUEUED
    assert task_store.get(uuid.uuid4()) is None


def test_create_rejects_duplicate_id(task_store: SqlScanTaskStore, queued: ScanTask) -> None:
    with pytest.raises(TaskAlreadyExistsError):
        task_store.create(queued)


def test_create_rejects_unknown_repository(task_store: SqlScanTaskStore) -> None:
    with pytest.raises(PersistenceIntegrityError):
        task_store.create(queued_task(uuid.uuid4(), tag="orphan"))


def test_create_rejects_unknown_report_reference(task_store: SqlScanTaskStore, repository) -> None:
    task = queued_task(repository.id, tag="cache-hit")
    completed = transition(
        task,
        status=ScanStatus.COMPLETED,
        progress=100,
        started_at=STARTED,
        finished_at=FIXED_TIME + timedelta(seconds=30),
        report_id=uuid.uuid4(),
    )
    with pytest.raises(PersistenceIntegrityError):
        task_store.create(completed)
    assert task_store.get(task.id) is None


def test_active_progress_updates_are_persisted(
    task_store: SqlScanTaskStore, queued: ScanTask
) -> None:
    fetching = transition(
        queued,
        status=ScanStatus.FETCHING,
        progress=10,
        current_stage="fetching",
        started_at=STARTED,
        commit_sha=COMMIT_SHA,
    )
    assert task_store.update(fetching) == fetching

    scanning = transition(
        fetching,
        status=ScanStatus.SCANNING,
        progress=55,
        current_stage="scanning",
    )
    stored = task_store.update(scanning)
    assert stored.status is ScanStatus.SCANNING
    assert stored.progress == 55
    assert stored.started_at == STARTED
    assert stored.commit_sha == COMMIT_SHA


def test_backward_stage_transition_is_rejected(
    task_store: SqlScanTaskStore, queued: ScanTask
) -> None:
    scanning = transition(queued, status=ScanStatus.SCANNING, progress=50, started_at=STARTED)
    task_store.update(scanning)

    back_to_fetch = transition(scanning, status=ScanStatus.FETCHING, progress=50)
    with pytest.raises(IllegalTaskTransitionError):
        task_store.update(back_to_fetch)
    assert task_store.get(scanning.id) == scanning


def test_decreasing_progress_is_rejected(task_store: SqlScanTaskStore, queued: ScanTask) -> None:
    scanning = transition(queued, status=ScanStatus.SCANNING, progress=80, started_at=STARTED)
    task_store.update(scanning)
    with pytest.raises(IllegalTaskTransitionError):
        task_store.update(transition(scanning, progress=10))


def test_commit_sha_cannot_change(task_store: SqlScanTaskStore, queued: ScanTask) -> None:
    fetching = transition(
        queued,
        status=ScanStatus.FETCHING,
        progress=5,
        started_at=STARTED,
        commit_sha=COMMIT_SHA,
    )
    task_store.update(fetching)
    with pytest.raises(IllegalTaskTransitionError):
        task_store.update(transition(fetching, progress=6, commit_sha=SECONDARY_SHA))


def test_terminal_tasks_are_immutable(task_store: SqlScanTaskStore, queued: ScanTask) -> None:
    cancelled = transition(
        queued,
        status=ScanStatus.CANCELLED,
        finished_at=FIXED_TIME + timedelta(seconds=5),
    )
    task_store.update(cancelled)
    with pytest.raises(IllegalTaskTransitionError):
        task_store.update(transition(cancelled, progress=0))


def test_update_unknown_task_raises(task_store: SqlScanTaskStore, queued: ScanTask) -> None:
    with pytest.raises(TaskNotFoundError):
        task_store.update(transition(queued, id=uuid.uuid4()))


def test_completed_task_must_reference_a_stored_report(
    task_store: SqlScanTaskStore, queued: ScanTask
) -> None:
    completed = transition(
        queued,
        status=ScanStatus.COMPLETED,
        progress=100,
        started_at=STARTED,
        finished_at=FIXED_TIME + timedelta(seconds=30),
        report_id=uuid.uuid4(),
    )
    with pytest.raises(PersistenceIntegrityError):
        task_store.update(completed)
    assert task_store.get(queued.id) == queued


def test_completion_flow_links_task_to_report(
    task_store: SqlScanTaskStore,
    report_store,
    repository,
    queued: ScanTask,
) -> None:
    from tests.integration.persistence.helpers import build_report

    report = report_store.save(build_report(repository_id=repository.id, task_id=queued.id))
    completed = transition(
        queued,
        status=ScanStatus.COMPLETED,
        progress=100,
        started_at=STARTED,
        finished_at=FIXED_TIME + timedelta(seconds=30),
        report_id=report.id,
        cache_hit=True,
    )
    stored = task_store.update(completed)
    assert stored.status is ScanStatus.COMPLETED
    assert stored.report_id == report.id
    assert stored.cache_hit is True


def test_failed_task_records_error(task_store: SqlScanTaskStore, queued: ScanTask) -> None:
    failed = transition(
        queued,
        status=ScanStatus.FAILED,
        progress=20,
        started_at=STARTED,
        finished_at=FIXED_TIME + timedelta(seconds=20),
        error_code=ErrorCode.SCANNER_EXECUTION_FAILED.value,
        error_message="scanner crashed",
    )
    stored = task_store.update(failed)
    assert stored.error_code == ErrorCode.SCANNER_EXECUTION_FAILED.value


def test_find_active_returns_newest_active_task(task_store: SqlScanTaskStore, repository) -> None:
    older = task_store.create(queued_task(repository.id, offset_seconds=0, tag="older"))
    newer = task_store.create(queued_task(repository.id, offset_seconds=10, tag="newer"))
    assert task_store.find_active(repository.id) == newer

    task_store.update(
        transition(
            newer,
            status=ScanStatus.CANCELLED,
            finished_at=FIXED_TIME + timedelta(seconds=15),
        )
    )
    assert task_store.find_active(repository.id) == older


def test_find_active_ignores_terminal_tasks_and_filters_commit(
    task_store: SqlScanTaskStore, repository
) -> None:
    cancelled = task_store.create(queued_task(repository.id, tag="terminal"))
    task_store.update(
        transition(
            cancelled,
            status=ScanStatus.CANCELLED,
            finished_at=FIXED_TIME + timedelta(seconds=1),
        )
    )
    assert task_store.find_active(repository.id) is None

    unbound = task_store.create(queued_task(repository.id, offset_seconds=5, tag="unbound"))
    bound = task_store.create(queued_task(repository.id, offset_seconds=6, tag="bound"))
    bound_active = task_store.update(
        transition(
            bound,
            status=ScanStatus.FETCHING,
            progress=10,
            started_at=STARTED,
            commit_sha=COMMIT_SHA,
        )
    )

    assert task_store.find_active(repository.id, COMMIT_SHA) == bound_active
    assert task_store.find_active(repository.id, SECONDARY_SHA) == unbound


def test_list_by_repository_is_paginated_and_newest_first(
    task_store: SqlScanTaskStore, repository
) -> None:
    created = [
        task_store.create(queued_task(repository.id, offset_seconds=offset, tag=f"t{offset}"))
        for offset in range(5)
    ]
    first = task_store.list_by_repository(repository.id, page=1, page_size=2)
    second = task_store.list_by_repository(repository.id, page=2, page_size=2)
    last = task_store.list_by_repository(repository.id, page=3, page_size=2)

    assert first.total == 5
    assert first.total_pages == 3
    assert len(first.items) == 2
    assert [task.created_at for task in first.items] == sorted(
        (task.created_at for task in first.items), reverse=True
    )
    assert len(second.items) == 2
    assert len(last.items) == 1
    seen = {task.id for page in (first, second, last) for task in page.items}
    assert seen == {task.id for task in created}

    empty = task_store.list_by_repository(uuid.uuid4())
    assert empty.total == 0
    assert empty.items == ()
    assert empty.total_pages == 0


def test_list_active_returns_leftovers_for_restart_recovery(
    task_store: SqlScanTaskStore, repository
) -> None:
    """Check 16: the store can enumerate leftovers before failing them."""
    queued_only = task_store.create(queued_task(repository.id, offset_seconds=1, tag="queued"))
    running = task_store.create(queued_task(repository.id, offset_seconds=2, tag="running"))
    task_store.update(
        transition(running, status=ScanStatus.SCANNING, progress=42, started_at=STARTED)
    )
    done = task_store.create(queued_task(repository.id, offset_seconds=3, tag="done"))
    task_store.update(
        transition(
            done,
            status=ScanStatus.CANCELLED,
            finished_at=FIXED_TIME + timedelta(seconds=4),
        )
    )

    active = task_store.list_active()
    assert [task.id for task in active] == [queued_only.id, running.id]
    assert [task.status for task in active] == [ScanStatus.QUEUED, ScanStatus.SCANNING]

    task_store.fail_stale_active(reason="restart")
    assert task_store.list_active() == ()


def test_fail_stale_active_marks_only_active_tasks(
    task_store: SqlScanTaskStore, repository, database: Database
) -> None:
    queued_only = task_store.create(queued_task(repository.id, offset_seconds=1, tag="queued"))
    running = task_store.create(queued_task(repository.id, offset_seconds=2, tag="running"))
    task_store.update(
        transition(running, status=ScanStatus.SCANNING, progress=42, started_at=STARTED)
    )
    cancelled = task_store.create(queued_task(repository.id, offset_seconds=3, tag="done"))
    task_store.update(
        transition(
            cancelled,
            status=ScanStatus.CANCELLED,
            finished_at=FIXED_TIME + timedelta(seconds=4),
        )
    )

    changed = task_store.fail_stale_active(reason="application restarted")
    assert changed == 2

    for task_id in (queued_only.id, running.id):
        stored = task_store.get(task_id)
        assert stored is not None
        assert stored.status is ScanStatus.FAILED
        assert stored.error_code == ErrorCode.SCAN_INTERRUPTED.value
        assert stored.error_message == "application restarted"
        assert stored.finished_at is not None
        assert stored.finished_at.tzinfo is not None
        assert stored.report_id is None

    terminal = task_store.get(cancelled.id)
    assert terminal is not None
    assert terminal.status is ScanStatus.CANCELLED

    assert task_store.fail_stale_active(reason="second startup") == 0


def test_store_satisfies_protocol(task_store: SqlScanTaskStore) -> None:
    from app.domain.ports.persistence import ScanTaskStore

    assert isinstance(task_store, ScanTaskStore)
