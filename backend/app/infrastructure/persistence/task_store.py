"""``ScanTaskStore`` over SQLite: durable task state with the frozen state machine.

The store never schedules work; it only records transitions produced by the
orchestration layer (BE-07). Illegal transitions raise ``ValueError`` so the
caller cannot silently corrupt task history.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import func, or_, select

from app.core.errors import ErrorCode
from app.domain.enums import ACTIVE_SCAN_STATUSES, ScanStatus
from app.domain.models.common import Page
from app.domain.models.task import ScanTask
from app.infrastructure.persistence.database import Database
from app.infrastructure.persistence.errors import (
    IllegalTaskTransitionError,
    PersistenceIntegrityError,
    TaskAlreadyExistsError,
    TaskNotFoundError,
    translate_sqlalchemy_errors,
)
from app.infrastructure.persistence.mappers import apply_task_to_row, task_from_row
from app.infrastructure.persistence.orm import ReportRow, RepositoryRow, ScanTaskRow

_ACTIVE_VALUES: tuple[str, ...] = tuple(status.value for status in ACTIVE_SCAN_STATUSES)

#: Forward-only stage order for active statuses (terminals are handled apart).
_STAGE_ORDER: dict[ScanStatus, int] = {
    ScanStatus.QUEUED: 0,
    ScanStatus.FETCHING: 1,
    ScanStatus.INDEXING: 2,
    ScanStatus.SCANNING: 3,
    ScanStatus.SCORING: 4,
    ScanStatus.GENERATING_REPORT: 5,
}


def _validate_transition(existing: ScanTask, updated: ScanTask) -> None:
    """Reject anything the frozen state machine would not produce."""
    if existing.id != updated.id:
        raise IllegalTaskTransitionError("task id is immutable")
    if existing.repository_id != updated.repository_id:
        raise IllegalTaskTransitionError("task repository_id is immutable")
    if existing.created_at != updated.created_at:
        raise IllegalTaskTransitionError("task created_at is immutable")
    if existing.is_terminal:
        raise IllegalTaskTransitionError(
            f"task {existing.id} is terminal ({existing.status.value}) and immutable"
        )
    if updated.progress < existing.progress:
        raise IllegalTaskTransitionError("task progress must not decrease")
    if existing.commit_sha is not None and updated.commit_sha != existing.commit_sha:
        raise IllegalTaskTransitionError("task commit_sha cannot change once recorded")
    if not updated.is_terminal and _STAGE_ORDER[updated.status] < _STAGE_ORDER[existing.status]:
        raise IllegalTaskTransitionError(
            f"cannot move task from {existing.status.value} back to {updated.status.value}"
        )


class SqlScanTaskStore:
    """Synchronous scan-task store (one transaction per call)."""

    def __init__(self, database: Database) -> None:
        self._db = database

    def create(self, task: ScanTask) -> ScanTask:
        with translate_sqlalchemy_errors("scan_task.create"), self._db.write_session() as session:
            if session.get(ScanTaskRow, str(task.id)) is not None:
                raise TaskAlreadyExistsError(f"scan task {task.id} already exists")
            if session.get(RepositoryRow, str(task.repository_id)) is None:
                raise PersistenceIntegrityError("scan task references an unknown repository")
            if task.report_id is not None and session.get(ReportRow, str(task.report_id)) is None:
                raise PersistenceIntegrityError("scan task references a report that does not exist")
            row = ScanTaskRow(
                id=str(task.id),
                repository_id=str(task.repository_id),
                commit_sha=task.commit_sha,
                status=task.status.value,
                progress=task.progress,
                current_stage=task.current_stage,
                report_id=str(task.report_id) if task.report_id else None,
                cache_hit=task.cache_hit,
                error_code=task.error_code,
                error_message=task.error_message,
                created_at=task.created_at,
                started_at=task.started_at,
                finished_at=task.finished_at,
            )
            session.add(row)
            session.flush()
            return task_from_row(row)

    def get(self, task_id: UUID) -> ScanTask | None:
        with translate_sqlalchemy_errors("scan_task.get"), self._db.session() as session:
            row = session.get(ScanTaskRow, str(task_id))
            return task_from_row(row) if row is not None else None

    def update(self, task: ScanTask) -> ScanTask:
        with translate_sqlalchemy_errors("scan_task.update"), self._db.write_session() as session:
            row = session.get(ScanTaskRow, str(task.id))
            if row is None:
                raise TaskNotFoundError(f"scan task {task.id} does not exist")
            existing = task_from_row(row)
            _validate_transition(existing, task)
            if task.report_id is not None and session.get(ReportRow, str(task.report_id)) is None:
                raise PersistenceIntegrityError("scan task references a report that does not exist")
            apply_task_to_row(row, task)
            session.flush()
            return task_from_row(row)

    def find_active(
        self,
        repository_id: UUID,
        commit_sha: str | None = None,
    ) -> ScanTask | None:
        """Most recent queued/running task, optionally narrowed to one commit."""
        with (
            translate_sqlalchemy_errors("scan_task.find_active"),
            self._db.session() as session,
        ):
            statement = select(ScanTaskRow).where(
                ScanTaskRow.repository_id == str(repository_id),
                ScanTaskRow.status.in_(_ACTIVE_VALUES),
            )
            if commit_sha is not None:
                statement = statement.where(
                    or_(
                        ScanTaskRow.commit_sha.is_(None),
                        ScanTaskRow.commit_sha == commit_sha,
                    )
                )
            statement = statement.order_by(
                ScanTaskRow.created_at.desc(), ScanTaskRow.id.desc()
            ).limit(1)
            row = session.scalars(statement).first()
            return task_from_row(row) if row is not None else None

    def list_by_repository(
        self,
        repository_id: UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[ScanTask]:
        with (
            translate_sqlalchemy_errors("scan_task.list_by_repository"),
            self._db.session() as session,
        ):
            total = session.scalar(
                select(func.count())
                .select_from(ScanTaskRow)
                .where(ScanTaskRow.repository_id == str(repository_id))
            )
            rows = session.scalars(
                select(ScanTaskRow)
                .where(ScanTaskRow.repository_id == str(repository_id))
                .order_by(ScanTaskRow.created_at.desc(), ScanTaskRow.id.desc())
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
            return Page.build(
                items=tuple(task_from_row(row) for row in rows),
                total=int(total or 0),
                page=page,
                page_size=page_size,
            )

    def list_active(self) -> tuple[ScanTask, ...]:
        """Every non-terminal task, oldest first.

        Startup recovery (BE-07) can inspect what the previous process left
        behind before deciding to fail or resume it. The store never schedules
        or resumes scans itself.
        """
        with (
            translate_sqlalchemy_errors("scan_task.list_active"),
            self._db.session() as session,
        ):
            rows = session.scalars(
                select(ScanTaskRow)
                .where(ScanTaskRow.status.in_(_ACTIVE_VALUES))
                .order_by(ScanTaskRow.created_at.asc(), ScanTaskRow.id.asc())
            ).all()
            return tuple(task_from_row(row) for row in rows)

    def fail_stale_active(self, *, reason: str) -> int:
        """Mark every non-terminal task FAILED/SCAN_INTERRUPTED (startup recovery).

        Returns the number of changed tasks. Terminal tasks are left untouched.
        """
        with (
            translate_sqlalchemy_errors("scan_task.fail_stale_active"),
            self._db.write_session() as session,
        ):
            rows = session.scalars(
                select(ScanTaskRow).where(ScanTaskRow.status.in_(_ACTIVE_VALUES))
            ).all()
            now = datetime.now(tz=timezone.utc)
            for row in rows:
                row.status = ScanStatus.FAILED.value
                row.error_code = ErrorCode.SCAN_INTERRUPTED.value
                row.error_message = reason[:2000]
                row.report_id = None
                # A queued task may never have started; FAILED tolerates that.
                # Never let finished_at precede created_at/started_at (skewed clocks).
                row.finished_at = max(now, row.created_at, row.started_at or row.created_at)
            session.flush()
            return len(rows)


__all__ = ["SqlScanTaskStore"]
