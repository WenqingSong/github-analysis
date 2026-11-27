"""Local fixtures: one temporary SQLite file per test, never the dev database."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from app.domain.models.report import Report
from app.domain.models.repository import Repository
from app.domain.models.task import ScanTask
from app.infrastructure.cache import SqlReportCache
from app.infrastructure.persistence import (
    Database,
    SqlAIAdviceStore,
    SqlFindingStore,
    SqlReportStore,
    SqlRepositoryStore,
    SqlScanTaskStore,
)
from tests.factories.builders import make_metadata, make_report
from tests.integration.persistence.helpers import build_findings, queued_task


@pytest.fixture()
def database_url(tmp_path: Path) -> str:
    return f"sqlite:///{tmp_path / 'be06-tests.sqlite3'}"


@pytest.fixture()
def database(database_url: str) -> Iterator[Database]:
    db = Database(database_url, busy_timeout_ms=5000)
    db.initialize()
    try:
        yield db
    finally:
        db.dispose()


@pytest.fixture()
def repository_store(database: Database) -> SqlRepositoryStore:
    return SqlRepositoryStore(database)


@pytest.fixture()
def task_store(database: Database) -> SqlScanTaskStore:
    return SqlScanTaskStore(database)


@pytest.fixture()
def report_store(database: Database) -> SqlReportStore:
    return SqlReportStore(database)


@pytest.fixture()
def finding_store(database: Database) -> SqlFindingStore:
    return SqlFindingStore(database)


@pytest.fixture()
def advice_store(database: Database) -> SqlAIAdviceStore:
    return SqlAIAdviceStore(database)


@pytest.fixture()
def report_cache(database: Database) -> SqlReportCache:
    return SqlReportCache(database)


@pytest.fixture()
def repository(repository_store: SqlRepositoryStore) -> Repository:
    return repository_store.upsert(make_metadata())


@pytest.fixture()
def queued(repository: Repository, task_store: SqlScanTaskStore) -> ScanTask:
    return task_store.create(queued_task(repository.id, tag="fixture-task"))


@pytest.fixture()
def stored_report(
    report_store: SqlReportStore,
    repository: Repository,
    queued: ScanTask,
) -> Report:
    report = make_report(repository_id=repository.id, task_id=queued.id, findings=build_findings())
    return report_store.save(report)
