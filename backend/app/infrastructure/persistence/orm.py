"""SQLAlchemy 2.0 ORM tables for RepoLens persistence.

The ORM is deliberately *separate* from the public domain models: every value
leaving this layer is re-validated through ``app.domain.models`` (see
``mappers.py``). Tables use a small number of related entities plus controlled
JSON columns, which keeps the schema auditable without over-normalising value
objects that are only ever read as part of their parent aggregate.

Key invariants encoded here:

* ``repositories`` is unique on ``(provider, provider_repository_id)`` — the
  stable external identity, not ``owner/name``.
* ``reports`` has **no** unique constraint on the cache key: ``force_rescan``
  legitimately creates several reports for the same key.
* ``findings`` is unique on ``(report_id, fingerprint)`` and keeps ``id`` and
  ``fingerprint`` as separate columns.
* ``report_cache_entries`` is a separate index table whose primary key is the
  cache-key digest; one key points at exactly one (latest) report.
* Every child table cascades from its report so a report is always either fully
  present or fully absent.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

UTC = timezone.utc


class Base(DeclarativeBase):
    """Declarative base for all persistence tables."""


class UtcDateTime(TypeDecorator):
    """Timezone-aware UTC timestamps stored as naive UTC (SQLite friendly).

    SQLite has no native timezone support; storing naive UTC keeps lexical
    ordering identical to chronological ordering and avoids mixing aware and
    naive datetimes across sessions.
    """

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("persisted timestamps must be timezone-aware UTC")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC)


class SchemaMetaRow(Base):
    """Single-row schema registry (no migration framework in V1.0)."""

    __tablename__ = "schema_meta"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    initialized_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


class RepositoryRow(Base):
    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint(
            "provider",
            "provider_repository_id",
            name="uq_repositories_provider_repo",
        ),
        Index("ix_repositories_provider_owner_name", "provider", "owner", "name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    provider_repository_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    owner: Mapped[str] = mapped_column(String(100), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    full_name: Mapped[str] = mapped_column(String(201), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    last_scanned_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)


class ScanTaskRow(Base):
    __tablename__ = "scan_tasks"
    __table_args__ = (
        Index("ix_scan_tasks_repository_created", "repository_id", "created_at"),
        Index("ix_scan_tasks_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    progress: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    current_stage: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Deliberately not a ForeignKey: ``reports.task_id`` already points back at
    # this table, and SQLite cannot ALTER TABLE to add the reverse constraint.
    # Referential integrity for this column is enforced in ScanTaskStore.
    report_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    cache_hit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)


class ReportRow(Base):
    """Immutable report header plus denormalised summary columns."""

    __tablename__ = "reports"
    __table_args__ = (
        Index("ix_reports_repository_created", "repository_id", "created_at"),
        Index("ix_reports_repository_commit", "repository_id", "commit_sha"),
        Index("ix_reports_inserted_at", "inserted_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    provider_repository_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    scoring_version: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_config_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    technologies_json: Mapped[str] = mapped_column(Text, nullable=False)
    projects_json: Mapped[str] = mapped_column(Text, nullable=False)
    coverage_json: Mapped[str] = mapped_column(Text, nullable=False)
    risk_summary_json: Mapped[str] = mapped_column(Text, nullable=False)
    rule_results_json: Mapped[str] = mapped_column(Text, nullable=False)
    ai_status: Mapped[str] = mapped_column(String(20), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    inserted_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    # Projection columns for ReportSummary and cacheability checks.
    final_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    readiness_level: Mapped[str] = mapped_column(String(20), nullable=False)
    coverage_status: Mapped[str] = mapped_column(String(20), nullable=False)
    provisional: Mapped[bool] = mapped_column(Boolean, nullable=False)
    security_gate_triggered: Mapped[bool] = mapped_column(Boolean, nullable=False)
    findings_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ReportScoreRow(Base):
    """1:1 score payload for a report (``ON DELETE CASCADE``)."""

    __tablename__ = "report_scores"

    report_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="CASCADE"), primary_key=True
    )
    final_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    readiness_level: Mapped[str] = mapped_column(String(20), nullable=False)
    provisional: Mapped[bool] = mapped_column(Boolean, nullable=False)
    security_gate_triggered: Mapped[bool] = mapped_column(Boolean, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


class FindingRow(Base):
    """Report finding (1:N) with queryable ordering columns."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("report_id", "fingerprint", name="uq_findings_report_fingerprint"),
        Index(
            "ix_findings_report_sort",
            "report_id",
            "severity_rank",
            "confidence_rank",
            "primary_path",
            "rule_id",
        ),
        Index("ix_findings_report_rule", "report_id", "rule_id"),
    )

    # Composite primary key: a finding belongs to exactly one report. ``Finding.id``
    # is a *domain* identity that scanners may derive deterministically (BE-03 uses
    # ``uuid5(fingerprint)``), so the same id legitimately repeats across reports of
    # the same snapshot (force_rescan). A globally unique ``id`` would reject the
    # second report; ``(report_id, id)`` is the natural, concurrency-safe key.
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    report_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("reports.id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    rule_id: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(20), nullable=False)
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    confidence: Mapped[str] = mapped_column(String(10), nullable=False)
    severity_rank: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence_rank: Mapped[int] = mapped_column(Integer, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    primary_path: Mapped[str] = mapped_column(String(1024), nullable=False, default="")
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


class AIAdviceRow(Base):
    """AI advice (1:N per report, unique on mode + prompt version)."""

    __tablename__ = "ai_advices"
    __table_args__ = (
        UniqueConstraint(
            "report_id",
            "provider_mode",
            "prompt_version",
            name="uq_ai_advices_report_mode_prompt",
        ),
        Index("ix_ai_advices_report_created", "report_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    report_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="CASCADE"), nullable=False
    )
    provider_mode: Mapped[str] = mapped_column(String(10), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    simulated: Mapped[bool] = mapped_column(Boolean, nullable=False)
    # Index-only column: the frozen AIAdvice model has no such field, so this is
    # a derived, sanitised fingerprint of the AI input context (no snippets).
    sanitized_context_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    inserted_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


class ReportCacheEntryRow(Base):
    """Cache index: one row per complete cache key, pointing at the latest report.

    The unique constraint on the key lives *here*, never on ``reports``: a forced
    re-scan inserts a new report row and only moves this pointer.
    """

    __tablename__ = "report_cache_entries"
    __table_args__ = (Index("ix_report_cache_entries_report", "report_id"),)

    key_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    provider_repository_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    scoring_version: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_config_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


#: Ordered table names, used by the schema audit and by tests.
TABLE_NAMES: tuple[str, ...] = (
    "schema_meta",
    "repositories",
    "scan_tasks",
    "reports",
    "report_scores",
    "findings",
    "ai_advices",
    "report_cache_entries",
)

__all__ = [
    "TABLE_NAMES",
    "AIAdviceRow",
    "Base",
    "FindingRow",
    "ReportCacheEntryRow",
    "ReportRow",
    "ReportScoreRow",
    "RepositoryRow",
    "ScanTaskRow",
    "SchemaMetaRow",
    "UtcDateTime",
]
