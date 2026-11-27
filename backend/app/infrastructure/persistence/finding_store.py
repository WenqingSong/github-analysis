"""``FindingStore`` over SQLite: filtering, stable ordering and pagination.

Ordering is ``severity -> confidence -> primary path -> rule id -> finding id``.
``severity_rank`` / ``confidence_rank`` are denormalised integers so the order
is expressed by the database (stable across pages) instead of by Python sorting
of a partially fetched result.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.common import Page
from app.domain.models.risk import Finding
from app.domain.ports.persistence import FindingQuery
from app.domain.security.paths import PathSanitizer
from app.infrastructure.persistence.database import Database
from app.infrastructure.persistence.errors import translate_sqlalchemy_errors
from app.infrastructure.persistence.mappers import finding_from_row
from app.infrastructure.persistence.orm import FindingRow
from app.infrastructure.security.path_sanitizer import default_path_sanitizer


def finding_order_columns() -> tuple:
    """Canonical deterministic ordering used by every finding read."""
    return (
        FindingRow.severity_rank.asc(),
        FindingRow.confidence_rank.asc(),
        FindingRow.primary_path.asc(),
        FindingRow.rule_id.asc(),
        FindingRow.id.asc(),
    )


def _apply_filters(statement, report_id: UUID, query: FindingQuery):
    statement = statement.where(FindingRow.report_id == str(report_id))
    if query.category is not None:
        statement = statement.where(FindingRow.category == query.category.value)
    if query.severity is not None:
        statement = statement.where(FindingRow.severity == query.severity.value)
    if query.confidence is not None:
        statement = statement.where(FindingRow.confidence == query.confidence.value)
    return statement


def load_findings_in_session(session: Session, report_id: UUID) -> list[FindingRow]:
    """Ordered rows for one report (used to rebuild the ``Report`` aggregate)."""
    return list(
        session.scalars(
            select(FindingRow)
            .where(FindingRow.report_id == str(report_id))
            .order_by(*finding_order_columns())
        ).all()
    )


class SqlFindingStore:
    """Synchronous finding store (one transaction per call)."""

    def __init__(
        self,
        database: Database,
        *,
        sanitizer: PathSanitizer | None = None,
    ) -> None:
        self._db = database
        # BE-FIX-03: findings are read individually by the REST layer, so the
        # read-side path redaction fallback must apply here too (not only when a
        # whole report is reconstructed).
        self._sanitizer = sanitizer or default_path_sanitizer()

    def list_findings(self, report_id: UUID, query: FindingQuery) -> Page[Finding]:
        with translate_sqlalchemy_errors("finding.list_findings"), self._db.session() as session:
            total = session.scalar(
                _apply_filters(select(func.count()).select_from(FindingRow), report_id, query)
            )
            rows = session.scalars(
                _apply_filters(select(FindingRow), report_id, query)
                .order_by(*finding_order_columns())
                .offset((query.page - 1) * query.page_size)
                .limit(query.page_size)
            ).all()
            return Page.build(
                items=tuple(finding_from_row(row, self._sanitizer) for row in rows),
                total=int(total or 0),
                page=query.page,
                page_size=query.page_size,
            )

    def get_finding(self, report_id: UUID, finding_id: UUID) -> Finding | None:
        with translate_sqlalchemy_errors("finding.get_finding"), self._db.session() as session:
            # Findings are keyed by (report_id, id): the same domain finding id can
            # legitimately exist in several reports of one snapshot. The mapping form
            # is used because it does not depend on primary-key column order.
            row = session.get(FindingRow, {"report_id": str(report_id), "id": str(finding_id)})
            if row is None:
                return None
            return finding_from_row(row, self._sanitizer)

    def count_by_severity(self, report_id: UUID) -> dict[Severity, int]:
        with (
            translate_sqlalchemy_errors("finding.count_by_severity"),
            self._db.session() as session,
        ):
            rows = session.execute(
                select(FindingRow.severity, func.count())
                .where(FindingRow.report_id == str(report_id))
                .group_by(FindingRow.severity)
            ).all()
        counts: dict[Severity, int] = dict.fromkeys(Severity, 0)
        for severity_value, count in rows:
            counts[Severity(severity_value)] = int(count)
        return counts

    # -- helpers for internal callers --------------------------------------
    def categories_present(self, report_id: UUID) -> frozenset[RiskCategory]:
        """Diagnostics helper: which categories actually produced findings."""
        with (
            translate_sqlalchemy_errors("finding.categories_present"),
            self._db.session() as session,
        ):
            values = session.scalars(
                select(FindingRow.category).where(FindingRow.report_id == str(report_id)).distinct()
            ).all()
        return frozenset(RiskCategory(value) for value in values)

    def confidence_counts(self, report_id: UUID) -> dict[Confidence, int]:
        """Diagnostics helper mirroring :meth:`count_by_severity` for confidence."""
        with (
            translate_sqlalchemy_errors("finding.confidence_counts"),
            self._db.session() as session,
        ):
            rows = session.execute(
                select(FindingRow.confidence, func.count())
                .where(FindingRow.report_id == str(report_id))
                .group_by(FindingRow.confidence)
            ).all()
        counts: dict[Confidence, int] = dict.fromkeys(Confidence, 0)
        for confidence_value, count in rows:
            counts[Confidence(confidence_value)] = int(count)
        return counts


__all__ = ["SqlFindingStore", "finding_order_columns", "load_findings_in_session"]
