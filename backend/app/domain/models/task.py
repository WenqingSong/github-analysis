"""Scan task and SSE progress event models."""

from __future__ import annotations

from typing import Self
from uuid import UUID

from pydantic import Field, model_validator

from app.domain.enums import TERMINAL_SCAN_STATUSES, ScanEventType, ScanStatus
from app.domain.models.common import CommitSha, DomainModel, UtcDateTime

ErrorCodeValue = str
_ACTIVE_STATUSES = frozenset(
    status for status in ScanStatus if status not in TERMINAL_SCAN_STATUSES
)


class ScanTask(DomainModel):
    """Durable scan task state.

    Allowed transitions (see CONTRACTS.md): ``QUEUED`` -> one of the active
    statuses -> one of the four terminal statuses. Legacy names (PENDING,
    RUNNING, SUCCEEDED, REUSED, INTERRUPTED) are not part of the contract;
    a task interrupted by a restart becomes ``FAILED`` with
    ``error_code=SCAN_INTERRUPTED``.
    """

    id: UUID
    repository_id: UUID
    commit_sha: CommitSha | None = None
    status: ScanStatus = ScanStatus.QUEUED
    progress: int = Field(default=0, ge=0, le=100)
    current_stage: str | None = Field(default=None, max_length=64)
    report_id: UUID | None = None
    cache_hit: bool = False
    error_code: ErrorCodeValue | None = Field(default=None, max_length=64)
    error_message: str | None = Field(default=None, max_length=2000)
    created_at: UtcDateTime
    started_at: UtcDateTime | None = None
    finished_at: UtcDateTime | None = None

    @model_validator(mode="after")
    def _check_state(self) -> Self:
        if self.status in _ACTIVE_STATUSES:
            if self.finished_at is not None:
                raise ValueError("active tasks cannot have finished_at")
            if self.status is ScanStatus.QUEUED:
                if self.started_at is not None:
                    raise ValueError("queued tasks cannot have started_at")
                if self.progress != 0:
                    raise ValueError("queued tasks start at progress 0")
            else:
                if self.started_at is None:
                    raise ValueError("started tasks require started_at")
                if self.report_id is not None:
                    raise ValueError("active tasks cannot reference a report")
            if self.error_code is not None:
                raise ValueError("active tasks cannot carry an error_code")
            return self

        # terminal
        if self.finished_at is None:
            raise ValueError("terminal tasks require finished_at")
        if self.started_at is not None and self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        if self.created_at > self.finished_at:
            raise ValueError("finished_at must not precede created_at")

        if self.status in {ScanStatus.COMPLETED, ScanStatus.PARTIAL}:
            if self.report_id is None:
                raise ValueError("COMPLETED/PARTIAL tasks must reference a report_id")
            if self.progress != 100:
                raise ValueError("COMPLETED/PARTIAL tasks are at progress 100")
            if self.error_code is not None:
                raise ValueError("successful tasks must not carry an error_code")
        else:
            if self.report_id is not None:
                raise ValueError("FAILED/CANCELLED tasks must not reference a report_id")
            if self.status is ScanStatus.FAILED and self.error_code is None:
                raise ValueError("FAILED tasks require an error_code")
        return self

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_SCAN_STATUSES

    @property
    def is_active(self) -> bool:
        return not self.is_terminal


class ScanProgressEvent(DomainModel):
    """One SSE event. ``sequence`` is monotonic per task."""

    event: ScanEventType
    task_id: UUID
    status: ScanStatus
    progress: int = Field(ge=0, le=100)
    sequence: int = Field(default=0, ge=0)
    message: str | None = Field(default=None, max_length=1000)
    report_id: UUID | None = None
    error_code: ErrorCodeValue | None = Field(default=None, max_length=64)
    timestamp: UtcDateTime

    @model_validator(mode="after")
    def _check_event(self) -> Self:
        if self.event is ScanEventType.COMPLETED:
            if self.status is not ScanStatus.COMPLETED:
                raise ValueError("scan.completed requires status COMPLETED")
            if self.report_id is None:
                raise ValueError("scan.completed requires report_id")
        if self.event is ScanEventType.PARTIAL:
            if self.status is not ScanStatus.PARTIAL:
                raise ValueError("scan.partial requires status PARTIAL")
            if self.report_id is None:
                raise ValueError("scan.partial requires report_id")
        if self.event is ScanEventType.FAILED:
            if self.status is not ScanStatus.FAILED:
                raise ValueError("scan.failed requires status FAILED")
            if self.error_code is None:
                raise ValueError("scan.failed requires error_code")
        if self.event is ScanEventType.CANCELLED and self.status is not ScanStatus.CANCELLED:
            raise ValueError("scan.cancelled requires status CANCELLED")
        if self.event is ScanEventType.STARTED and self.status is ScanStatus.QUEUED:
            raise ValueError("scan.started requires a running status")
        return self

    @property
    def is_terminal(self) -> bool:
        return self.event in {
            ScanEventType.COMPLETED,
            ScanEventType.PARTIAL,
            ScanEventType.FAILED,
            ScanEventType.CANCELLED,
        }


__all__ = ["ScanProgressEvent", "ScanTask"]
