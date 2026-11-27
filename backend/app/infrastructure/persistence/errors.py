"""Persistence-layer errors and safe logging helpers.

Error messages intentionally carry **no business payload**: they name the
operation only. Database exceptions are logged with the exception class and a
redacted, truncated message so that SQL parameters, finding snippets or report
content never reach the log stream (see CONTRACTS.md §10).
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger("repolens.persistence")


class PersistenceError(Exception):
    """Base class for storage failures (connection, transaction, integrity)."""


class DatabaseNotInitializedError(PersistenceError):
    """The database was used before ``Database.initialize()`` completed."""


class SchemaVersionMismatchError(PersistenceError):
    """The database reports a schema version this build cannot serve.

    Covers an unknown/unsupported version and a database written by a *newer*
    application build. There is no migration framework: the error is raised
    before any write so existing data is preserved, and the operator decides
    whether to run the newer build or point the service at another file.
    """


class SchemaStructureMismatchError(SchemaVersionMismatchError):
    """The persisted structure does not match the structure this build requires.

    Raised by ``Database.initialize`` *before* any table is created or altered:
    the physical structure is inspected with SQLite PRAGMAs (primary-key
    ordinals included) rather than inferred from the ORM. A legacy database
    whose ``findings`` primary key is ``(id)`` instead of ``(report_id, id)`` is
    rejected here, so the failure surfaces at startup instead of during a scan
    write. The database file is never deleted, rebuilt or auto-migrated.
    """


class PersistenceIntegrityError(PersistenceError):
    """A referenced entity is missing or stored rows are internally inconsistent."""


class ReportCorruptionError(PersistenceError):
    """A stored report is missing required related rows (score/findings).

    Such a report is never returned as a complete report; surfacing the defect
    is safer than exposing a header without findings or score.
    """


class ReportAlreadyExistsError(ValueError):
    """Reports are immutable: writing the same ``report.id`` twice is rejected."""


class IllegalTaskTransitionError(ValueError):
    """A scan-task update violates the frozen state machine."""


class TaskNotFoundError(LookupError):
    """``ScanTaskStore.update`` was called for an unknown task id."""


class TaskAlreadyExistsError(ValueError):
    """``ScanTaskStore.create`` was called with an existing task id."""


class NonCacheableReportError(ValueError):
    """Only complete, non-provisional reports may enter the report cache."""


class SuccessfulAdviceOverwriteError(ValueError):
    """A failed AI advice must not replace an already completed advice row."""


def log_persistence_error(operation: str, exc: BaseException) -> None:
    """Log a storage failure without SQL parameters or stored documents.

    SQLAlchemy error messages embed the failing statement *and its bound
    parameters* (which contain finding text, report payloads, …), so only the
    exception class and the driver error name are logged.
    """
    origin = getattr(exc, "orig", None)
    driver_error = ""
    if origin is not None:
        driver_error = str(getattr(origin, "sqlite_errorname", "") or type(origin).__name__)
    logger.error(
        "persistence operation failed",
        extra={
            "context": {
                "operation": operation,
                "error_type": type(exc).__name__,
                "driver_error": driver_error[:80],
            }
        },
    )


@contextmanager
def translate_sqlalchemy_errors(operation: str) -> Iterator[None]:
    """Convert driver/ORM failures into a generic :class:`PersistenceError`.

    The original exception is preserved as ``__cause__`` for debugging; its
    message is never embedded in the public error text.
    """
    try:
        yield
    except SQLAlchemyError as exc:
        log_persistence_error(operation, exc)
        raise PersistenceError(f"database operation failed: {operation}") from exc


__all__ = [
    "DatabaseNotInitializedError",
    "IllegalTaskTransitionError",
    "NonCacheableReportError",
    "PersistenceError",
    "PersistenceIntegrityError",
    "ReportAlreadyExistsError",
    "ReportCorruptionError",
    "SchemaStructureMismatchError",
    "SchemaVersionMismatchError",
    "SuccessfulAdviceOverwriteError",
    "TaskAlreadyExistsError",
    "TaskNotFoundError",
    "log_persistence_error",
    "translate_sqlalchemy_errors",
]
