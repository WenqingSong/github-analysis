"""``ReportStore`` over SQLite: atomic, immutable report persistence.

``save`` writes the report header, its score and every finding inside **one**
transaction: a failure anywhere rolls the whole report back, so a header can
never be visible without its findings or score. Reports are immutable — a
re-scan inserts a new row with a new id, and the cache index is what moves.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.enums import Severity
from app.domain.models.common import Page
from app.domain.models.report import Report, ReportSummary
from app.domain.models.scoring import ReadinessScore
from app.domain.security.paths import PathSanitizer
from app.infrastructure.persistence.database import Database
from app.infrastructure.persistence.errors import (
    PersistenceIntegrityError,
    ReportAlreadyExistsError,
    ReportCorruptionError,
    translate_sqlalchemy_errors,
)
from app.infrastructure.persistence.finding_store import load_findings_in_session
from app.infrastructure.persistence.mappers import (
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    dump_model,
    dump_models,
    primary_path,
    report_from_rows,
    score_from_row,
    summary_from_row,
)
from app.infrastructure.persistence.orm import (
    FindingRow,
    ReportRow,
    ReportScoreRow,
    RepositoryRow,
    ScanTaskRow,
)
from app.infrastructure.security.path_sanitizer import default_path_sanitizer


def _report_order() -> tuple:
    """Newest report first; insertion order breaks equal generation timestamps."""
    return (
        ReportRow.created_at.desc(),
        ReportRow.inserted_at.desc(),
        ReportRow.id.desc(),
    )


def load_report_in_session(
    session: Session,
    report_id: UUID,
    sanitizer: PathSanitizer | None = None,
) -> Report | None:
    """Rebuild a report aggregate from one session, fail-closed on corruption."""
    row = session.get(ReportRow, str(report_id))
    if row is None:
        return None
    score_row = session.get(ReportScoreRow, str(report_id))
    if score_row is None:
        raise ReportCorruptionError(f"report {report_id} is missing its score row")
    finding_rows = load_findings_in_session(session, report_id)
    if len(finding_rows) != row.findings_total:
        raise ReportCorruptionError(
            f"report {report_id} stores {len(finding_rows)} findings, header declares "
            f"{row.findings_total}"
        )
    return report_from_rows(row, score_row, finding_rows, sanitizer=sanitizer)


def _dump_all(values: Iterable[BaseModel]) -> str:
    return dump_models(values)


class SqlReportStore:
    """Synchronous report store (one transaction per call)."""

    def __init__(
        self,
        database: Database,
        *,
        sanitizer: PathSanitizer | None = None,
    ) -> None:
        self._db = database
        # BE-FIX-03: the store is the last stop before disk, so it is also the
        # authoritative place where credential-shaped paths are removed. The
        # default keeps adapters constructible without settings while still
        # (idempotently) redacting an object that bypassed the scan pipeline.
        self._sanitizer = sanitizer or default_path_sanitizer()

    # -- write -------------------------------------------------------------
    def save(self, report: Report) -> Report:
        # Persist only the safe projection: SQLite must never hold the raw file
        # name, and the returned object is what a subsequent ``get`` would give.
        # Fingerprints/evidence hashes are untouched (they were computed from the
        # original scanner identity), so de-duplication stays deterministic.
        report = self._sanitizer.report(report)
        with translate_sqlalchemy_errors("report.save"), self._db.write_session() as session:
            if session.get(ReportRow, str(report.id)) is not None:
                raise ReportAlreadyExistsError(
                    "reports are immutable; a re-scan must create a new report"
                )
            if session.get(RepositoryRow, str(report.repository_id)) is None:
                raise PersistenceIntegrityError("report references an unknown repository")
            if session.get(ScanTaskRow, str(report.task_id)) is None:
                raise PersistenceIntegrityError("report references an unknown scan task")

            score = report.score
            summary = report.risk_summary
            session.add(
                ReportRow(
                    id=str(report.id),
                    repository_id=str(report.repository_id),
                    task_id=str(report.task_id),
                    provider=report.provider.value,
                    provider_repository_id=report.provider_repository_id,
                    commit_sha=report.commit_sha,
                    branch=report.branch,
                    schema_version=report.schema_version,
                    engine_version=report.engine_version,
                    rule_version=report.rule_version,
                    scoring_version=report.scoring_version,
                    scan_policy_version=report.scan_policy_version,
                    scan_config_hash=report.scan_config_hash,
                    technologies_json=_dump_all(report.technologies),
                    projects_json=_dump_all(report.projects),
                    coverage_json=dump_model(report.coverage),
                    risk_summary_json=dump_model(summary),
                    rule_results_json=_dump_all(report.rule_results),
                    ai_status=report.ai_status.value,
                    created_at=report.created_at,
                    inserted_at=datetime.now(tz=timezone.utc),
                    final_score=score.final_score,
                    readiness_level=score.readiness_level.value,
                    coverage_status=report.coverage.status.value,
                    provisional=score.provisional,
                    security_gate_triggered=score.security_gate_triggered,
                    findings_total=summary.total_findings,
                    critical_count=summary.by_severity[Severity.CRITICAL],
                    high_count=summary.by_severity[Severity.HIGH],
                )
            )
            session.add(
                ReportScoreRow(
                    report_id=str(report.id),
                    final_score=score.final_score,
                    readiness_level=score.readiness_level.value,
                    provisional=score.provisional,
                    security_gate_triggered=score.security_gate_triggered,
                    payload_json=dump_model(score),
                )
            )
            # Flush the header (and its 1:1 score) first so the findings'
            # foreign keys resolve inside the same transaction.
            session.flush()
            for finding in report.findings:
                session.add(
                    FindingRow(
                        id=str(finding.id),
                        report_id=str(report.id),
                        rule_id=finding.rule_id,
                        category=finding.category.value,
                        severity=finding.severity.value,
                        confidence=finding.confidence.value,
                        severity_rank=SEVERITY_RANK[finding.severity],
                        confidence_rank=CONFIDENCE_RANK[finding.confidence],
                        fingerprint=finding.fingerprint,
                        title=finding.title,
                        primary_path=primary_path(finding),
                        occurrence_count=finding.occurrence_count,
                        payload_json=dump_model(finding),
                    )
                )
            session.flush()
            return report

    # -- read --------------------------------------------------------------
    def get(self, report_id: UUID) -> Report | None:
        with translate_sqlalchemy_errors("report.get"), self._db.session() as session:
            return load_report_in_session(session, report_id, self._sanitizer)

    def get_summary(self, report_id: UUID) -> ReportSummary | None:
        with translate_sqlalchemy_errors("report.get_summary"), self._db.session() as session:
            row = session.get(ReportRow, str(report_id))
            return summary_from_row(row) if row is not None else None

    def get_score(self, report_id: UUID) -> ReadinessScore | None:
        with translate_sqlalchemy_errors("report.get_score"), self._db.session() as session:
            if session.get(ReportRow, str(report_id)) is None:
                return None
            score_row = session.get(ReportScoreRow, str(report_id))
            if score_row is None:
                raise ReportCorruptionError(f"report {report_id} is missing its score row")
            return score_from_row(score_row)

    def list_by_repository(
        self,
        repository_id: UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[ReportSummary]:
        with (
            translate_sqlalchemy_errors("report.list_by_repository"),
            self._db.session() as session,
        ):
            total = session.scalar(
                select(func.count())
                .select_from(ReportRow)
                .where(ReportRow.repository_id == str(repository_id))
            )
            rows = session.scalars(
                select(ReportRow)
                .where(ReportRow.repository_id == str(repository_id))
                .order_by(*_report_order())
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
            return Page.build(
                items=tuple(summary_from_row(row) for row in rows),
                total=int(total or 0),
                page=page,
                page_size=page_size,
            )

    def latest_for_commit(self, repository_id: UUID, commit_sha: str) -> Report | None:
        with (
            translate_sqlalchemy_errors("report.latest_for_commit"),
            self._db.session() as session,
        ):
            row = session.scalars(
                select(ReportRow)
                .where(
                    ReportRow.repository_id == str(repository_id),
                    ReportRow.commit_sha == commit_sha,
                )
                .order_by(*_report_order())
                .limit(1)
            ).first()
            if row is None:
                return None
            return load_report_in_session(session, UUID(row.id), self._sanitizer)

    # -- helpers -----------------------------------------------------------
    def count_by_repository(self, repository_id: UUID) -> int:
        """Number of stored reports for a repository (history size)."""
        with (
            translate_sqlalchemy_errors("report.count_by_repository"),
            self._db.session() as session,
        ):
            total = session.scalar(
                select(func.count())
                .select_from(ReportRow)
                .where(ReportRow.repository_id == str(repository_id))
            )
            return int(total or 0)


__all__ = ["SqlReportStore", "load_report_in_session"]
