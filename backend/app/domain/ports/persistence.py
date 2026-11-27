"""Persistence ports (BE-06 implementation: SQLAlchemy 2.0 + SQLite).

All ports are **synchronous**. The async orchestration layer calls them through
a controlled thread executor (``anyio.to_thread``) and never shares a SQLAlchemy
``Session`` across threads.

Implementations must guarantee:
* one short transaction per call, no session reuse across calls;
* atomic writes of a report together with its findings and score;
* immutable history: a re-scan never overwrites an existing report row;
* deterministic ordering for paginated results.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable
from uuid import UUID

from pydantic import Field

from app.domain.enums import AIMode, Confidence, RepositoryProviderName, RiskCategory, Severity
from app.domain.models.ai import AIAdvice
from app.domain.models.common import DomainModel, Page
from app.domain.models.report import Report, ReportCacheKey, ReportSummary
from app.domain.models.repository import Repository, RepositoryMetadata
from app.domain.models.risk import Finding
from app.domain.models.scoring import ReadinessScore
from app.domain.models.task import ScanTask


class FindingQuery(DomainModel):
    """Filter/sort/pagination for findings (mirrors the API query string).

    Default ordering is severity (CRITICAL first), confidence (HIGH first),
    then path and rule id, so pagination is stable.
    """

    category: RiskCategory | None = None
    severity: Severity | None = None
    confidence: Confidence | None = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)


@runtime_checkable
class RepositoryStore(Protocol):
    def upsert(self, metadata: RepositoryMetadata) -> Repository:
        """Insert or update by ``(provider, provider_repository_id)``."""
        ...

    def get(self, repository_id: UUID) -> Repository | None: ...

    def get_by_provider_id(
        self,
        provider: RepositoryProviderName,
        provider_repository_id: int,
    ) -> Repository | None: ...


@runtime_checkable
class ScanTaskStore(Protocol):
    def create(self, task: ScanTask) -> ScanTask: ...

    def get(self, task_id: UUID) -> ScanTask | None: ...

    def update(self, task: ScanTask) -> ScanTask:
        """Persist a state transition; must reject illegal transitions."""
        ...

    def find_active(
        self,
        repository_id: UUID,
        commit_sha: str | None = None,
    ) -> ScanTask | None:
        """Return a queued/running task that a new request may be merged into."""
        ...

    def list_by_repository(
        self,
        repository_id: UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[ScanTask]: ...

    def fail_stale_active(self, *, reason: str) -> int:
        """Mark leftover active tasks as FAILED/SCAN_INTERRUPTED on startup."""
        ...


@runtime_checkable
class ReportStore(Protocol):
    def save(self, report: Report) -> Report:
        """Atomically persist report + findings + score."""
        ...

    def get(self, report_id: UUID) -> Report | None: ...

    def get_summary(self, report_id: UUID) -> ReportSummary | None: ...

    def get_score(self, report_id: UUID) -> ReadinessScore | None: ...

    def list_by_repository(
        self,
        repository_id: UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[ReportSummary]: ...

    def latest_for_commit(self, repository_id: UUID, commit_sha: str) -> Report | None: ...


@runtime_checkable
class FindingStore(Protocol):
    def list_findings(self, report_id: UUID, query: FindingQuery) -> Page[Finding]:
        """Ordered by severity, confidence, path, rule id."""
        ...

    def get_finding(self, report_id: UUID, finding_id: UUID) -> Finding | None: ...

    def count_by_severity(self, report_id: UUID) -> dict[Severity, int]: ...


@runtime_checkable
class AIAdviceStore(Protocol):
    def save(self, advice: AIAdvice) -> AIAdvice: ...

    def get_latest(self, report_id: UUID, *, mode: AIMode | None = None) -> AIAdvice | None: ...

    def list_by_report(
        self,
        report_id: UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[AIAdvice]: ...


@runtime_checkable
class ReportCache(Protocol):
    """Cache of *complete* reports keyed by :class:`ReportCacheKey`.

    Only ``Report.is_cacheable`` reports may be stored or returned. Partial and
    failed reports never participate in cache hits.
    """

    def lookup(self, key: ReportCacheKey) -> Report | None: ...

    def store(self, key: ReportCacheKey, report_id: UUID) -> None: ...

    def invalidate(self, key: ReportCacheKey) -> None: ...


__all__ = [
    "AIAdviceStore",
    "FindingQuery",
    "FindingStore",
    "ReportCache",
    "ReportStore",
    "RepositoryStore",
    "ScanTaskStore",
]
