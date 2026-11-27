"""SQLite foreign-key enforcement and ``ON DELETE CASCADE`` (check 15)."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError

from app.domain.enums import AIMode
from app.domain.models.report import Report
from app.infrastructure.persistence import Database, SqlAIAdviceStore
from app.infrastructure.persistence.orm import (
    AIAdviceRow,
    FindingRow,
    ReportCacheEntryRow,
    ReportRow,
    ReportScoreRow,
)
from tests.integration.persistence.helpers import advice_for, queued_task

pytestmark = pytest.mark.integration


def _count(database: Database, model) -> int:
    with database.session() as session:
        return int(session.scalar(select(func.count()).select_from(model)) or 0)


def test_foreign_keys_pragma_is_enabled(database: Database) -> None:
    with database.engine.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1


def test_raw_insert_with_unknown_report_is_rejected(database: Database) -> None:
    with pytest.raises(IntegrityError), database.write_session() as session:
        session.execute(
            text(
                "INSERT INTO report_scores "
                "(report_id, readiness_level, provisional, security_gate_triggered, payload_json) "
                "VALUES ('00000000-0000-0000-0000-000000000000', 'UNKNOWN', 1, 0, '{}')"
            )
        )
    assert _count(database, ReportScoreRow) == 0


def test_deleting_a_report_cascades_to_children(
    database: Database,
    report_cache,
    report_store,
    advice_store: SqlAIAdviceStore,
    stored_report: Report,
) -> None:
    advice_store.save(advice_for(stored_report.id, mode=AIMode.mock))
    report_cache.store(stored_report.cache_key(), stored_report.id)
    assert _count(database, FindingRow) == 6
    assert _count(database, ReportScoreRow) == 1
    assert _count(database, AIAdviceRow) == 1
    assert _count(database, ReportCacheEntryRow) == 1

    with database.write_session() as session:
        session.execute(delete(ReportRow).where(ReportRow.id == str(stored_report.id)))

    assert _count(database, ReportRow) == 0
    assert _count(database, FindingRow) == 0
    assert _count(database, ReportScoreRow) == 0
    assert _count(database, AIAdviceRow) == 0
    assert _count(database, ReportCacheEntryRow) == 0


def test_deleting_a_repository_cascades_to_tasks_and_reports(
    database: Database,
    repository,
    queued,
    stored_report: Report,
) -> None:
    from app.infrastructure.persistence.orm import RepositoryRow, ScanTaskRow

    assert _count(database, ScanTaskRow) == 1
    assert _count(database, ReportRow) == 1

    with database.write_session() as session:
        session.execute(delete(RepositoryRow).where(RepositoryRow.id == str(repository.id)))

    assert _count(database, RepositoryRow) == 0
    assert _count(database, ScanTaskRow) == 0
    assert _count(database, ReportRow) == 0
    assert _count(database, FindingRow) == 0


def test_task_cannot_reference_a_missing_repository(database: Database) -> None:
    from app.infrastructure.persistence import PersistenceIntegrityError, SqlScanTaskStore

    store = SqlScanTaskStore(database)
    with pytest.raises(PersistenceIntegrityError):
        store.create(queued_task(uuid.uuid4(), tag="fk"))
