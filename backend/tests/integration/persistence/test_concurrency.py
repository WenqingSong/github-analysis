"""Threaded write safety: no shared sessions, no "database is locked" (check 14).

Each worker builds its own objects/sessions; the store serialises write
transactions with a process-wide lock plus SQLite ``busy_timeout``.
"""

from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select

from app.domain.enums import AIMode, ScanStatus
from app.domain.models.report import Report
from app.domain.models.task import ScanTask
from app.infrastructure.persistence import (
    Database,
    SqlAIAdviceStore,
    SqlReportStore,
    SqlScanTaskStore,
)
from app.infrastructure.persistence.orm import AIAdviceRow, FindingRow, ReportRow, ScanTaskRow
from tests.integration.persistence.helpers import (
    FINDING_SPECS,
    advance_task,
    advice_for,
    build_findings,
    build_report,
    queued_task,
)

pytestmark = pytest.mark.integration

WORKERS = 8
PER_WORKER = 8


def _count(database: Database, model) -> int:
    with database.session() as session:
        return int(session.scalar(select(func.count()).select_from(model)) or 0)


def test_concurrent_first_use_of_the_same_file(database_url: str) -> None:
    """Schema creation is serialised: no racing ``CREATE TABLE`` failures."""
    handles = [Database(database_url) for _ in range(WORKERS)]
    barrier = threading.Barrier(WORKERS)
    errors: list[BaseException] = []

    def initialise(handle: Database) -> None:
        try:
            barrier.wait(timeout=10)
            handle.initialize()
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(initialise, handles))

    try:
        assert errors == []
        assert all(handle.is_initialized for handle in handles)
        for handle in handles:
            assert handle.stored_schema_version() is not None
    finally:
        for handle in handles:
            handle.dispose()


def test_concurrent_task_creation(
    database: Database,
    task_store: SqlScanTaskStore,
    repository,
) -> None:
    now = datetime.now(tz=timezone.utc)
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            for _ in range(PER_WORKER):
                task = ScanTask(
                    id=uuid.uuid4(),
                    repository_id=repository.id,
                    created_at=now,
                )
                task_store.create(task)
                task_store.update(
                    advance_task(task, status=ScanStatus.FETCHING, progress=5, started_at=now)
                )
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(WORKERS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert errors == []
    assert _count(database, ScanTaskRow) == WORKERS * PER_WORKER
    page = task_store.list_by_repository(repository.id, page=1, page_size=100)
    assert page.total == WORKERS * PER_WORKER
    assert all(task.status is ScanStatus.FETCHING for task in page.items)


def test_concurrent_updates_to_the_same_task(
    database: Database,
    task_store: SqlScanTaskStore,
    repository,
) -> None:
    now = datetime.now(tz=timezone.utc)
    task = task_store.create(queued_task(repository.id, tag="contended"))
    target = advance_task(task, status=ScanStatus.SCANNING, progress=70, started_at=now)

    barrier = threading.Barrier(WORKERS)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait(timeout=10)
            task_store.update(target)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(WORKERS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert errors == []
    stored = task_store.get(task.id)
    assert stored == target
    assert _count(database, ScanTaskRow) == 1


def test_concurrent_report_writes_with_findings(
    database: Database,
    task_store: SqlScanTaskStore,
    report_store: SqlReportStore,
    repository,
) -> None:
    tasks = [
        task_store.create(queued_task(repository.id, offset_seconds=index, tag=f"pool{index}"))
        for index in range(WORKERS * 2)
    ]
    specs = FINDING_SPECS

    def findings_for(index: int):
        # Finding ids are globally unique entities: every report gets its own.
        return build_findings(
            tuple(
                (f"{rule_id}-{index}", category, severity, confidence, path)
                for rule_id, category, severity, confidence, path in specs
            )
        )

    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            report = build_report(
                repository_id=repository.id,
                task_id=tasks[index].id,
                findings=findings_for(index),
                commission=index,
            )
            report_store.save(report)
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(worker, range(WORKERS * 2)))

    assert errors == []
    assert _count(database, ReportRow) == WORKERS * 2
    assert _count(database, FindingRow) == WORKERS * 2 * len(specs)
    page = report_store.list_by_repository(repository.id, page=1, page_size=100)
    assert page.total == WORKERS * 2
    for summary in page.items:
        assert summary.findings_total == len(specs)


def test_concurrent_ai_advice_writes(
    database: Database,
    advice_store: SqlAIAdviceStore,
    stored_report: Report,
) -> None:
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            mode = AIMode.mock if index % 2 == 0 else AIMode.real
            advice_store.save(
                advice_for(
                    stored_report.id,
                    mode=mode,
                    prompt_version=f"1.0.{index}",
                )
            )
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(worker, range(WORKERS)))

    assert errors == []
    assert _count(database, AIAdviceRow) == WORKERS
    assert advice_store.list_by_report(stored_report.id, page_size=100).total == WORKERS


def test_readers_do_not_fail_while_writes_are_in_flight(
    database: Database,
    task_store: SqlScanTaskStore,
    report_store: SqlReportStore,
    repository,
) -> None:
    now = datetime.now(tz=timezone.utc)
    errors: list[BaseException] = []
    stop = threading.Event()

    def writer() -> None:
        try:
            for _ in range(40):
                task = ScanTask(
                    id=uuid.uuid4(),
                    repository_id=repository.id,
                    created_at=now,
                )
                task_store.create(task)
                report_store.list_by_repository(repository.id, page=1, page_size=10)
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop.set()

    def reader() -> None:
        try:
            while not stop.is_set():
                task_store.list_by_repository(repository.id, page=1, page_size=5)
                report_store.count_by_repository(repository.id)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer)] + [
        threading.Thread(target=reader) for _ in range(3)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert errors == []
    assert _count(database, ScanTaskRow) == 40
