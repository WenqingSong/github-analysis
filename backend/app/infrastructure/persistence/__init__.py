"""SQLAlchemy/SQLite persistence adapters (owner: BE-06).

Public import surface for wiring (BE-09)::

    from app.infrastructure.persistence import initialize_database, SqlRepositoryStore

    database = initialize_database(settings)
    repositories = SqlRepositoryStore(database)
    ...

Every store is synchronous and creates one short transaction per call; bodies of
work must run them in a controlled thread executor (never share sessions).
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.config import Settings
from app.domain.security.paths import PathSanitizer
from app.infrastructure.persistence.ai_advice_store import SqlAIAdviceStore
from app.infrastructure.persistence.database import (
    Database,
    create_database,
    initialize_database,
    write_lock_for,
)
from app.infrastructure.persistence.errors import (
    DatabaseNotInitializedError,
    IllegalTaskTransitionError,
    NonCacheableReportError,
    PersistenceError,
    PersistenceIntegrityError,
    ReportAlreadyExistsError,
    ReportCorruptionError,
    SchemaStructureMismatchError,
    SchemaVersionMismatchError,
    SuccessfulAdviceOverwriteError,
    TaskAlreadyExistsError,
    TaskNotFoundError,
)
from app.infrastructure.persistence.finding_store import SqlFindingStore
from app.infrastructure.persistence.orm import TABLE_NAMES, Base
from app.infrastructure.persistence.report_store import SqlReportStore
from app.infrastructure.persistence.repository_store import SqlRepositoryStore
from app.infrastructure.persistence.task_store import SqlScanTaskStore
from app.infrastructure.security.path_sanitizer import build_path_sanitizer
from app.infrastructure.security.redactor import HmacRedactor


@dataclass(frozen=True, slots=True)
class StoreBundle:
    """All persistence ports backed by one database handle.

    The report cache lives in ``app.infrastructure.cache`` (separate ownership
    boundary) and is wired explicitly by BE-09.
    """

    database: Database
    repositories: SqlRepositoryStore
    scan_tasks: SqlScanTaskStore
    reports: SqlReportStore
    findings: SqlFindingStore
    ai_advice: SqlAIAdviceStore


def build_store_bundle(
    database: Database,
    *,
    sanitizer: PathSanitizer | None = None,
) -> StoreBundle:
    """Construct every persistence adapter over an initialised database.

    ``sanitizer`` is shared by the report and finding stores so that the
    externally visible paths of a persisted report (BE-FIX-03) are redacted on
    write and, as a fallback for historical rows, on read.
    """
    database.initialize()
    resolved = sanitizer or build_path_sanitizer()
    return StoreBundle(
        database=database,
        repositories=SqlRepositoryStore(database),
        scan_tasks=SqlScanTaskStore(database),
        reports=SqlReportStore(database, sanitizer=resolved),
        findings=SqlFindingStore(database, sanitizer=resolved),
        ai_advice=SqlAIAdviceStore(database),
    )


def build_store_bundle_from_settings(settings: Settings) -> StoreBundle:
    """Convenience for application startup: create + initialise + construct."""
    return build_store_bundle(
        create_database(settings),
        sanitizer=build_path_sanitizer(HmacRedactor.from_settings(settings)),
    )


__all__ = [
    "TABLE_NAMES",
    "Base",
    "Database",
    "DatabaseNotInitializedError",
    "IllegalTaskTransitionError",
    "NonCacheableReportError",
    "PersistenceError",
    "PersistenceIntegrityError",
    "ReportAlreadyExistsError",
    "ReportCorruptionError",
    "SchemaStructureMismatchError",
    "SchemaVersionMismatchError",
    "SqlAIAdviceStore",
    "SqlFindingStore",
    "SqlReportStore",
    "SqlRepositoryStore",
    "SqlScanTaskStore",
    "StoreBundle",
    "SuccessfulAdviceOverwriteError",
    "TaskAlreadyExistsError",
    "TaskNotFoundError",
    "build_store_bundle",
    "build_store_bundle_from_settings",
    "create_database",
    "initialize_database",
    "write_lock_for",
]
