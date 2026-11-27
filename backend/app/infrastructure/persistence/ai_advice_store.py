"""``AIAdviceStore`` over SQLite.

Invariants enforced here:

* the row is unique on ``(report_id, provider_mode, prompt_version)`` — mock and
  real advice can never shadow each other;
* storing advice never touches the ``reports`` table, so AI output cannot
  rewrite the static-analysis facts of the report;
* a failed advice cannot replace an already ``COMPLETED`` advice for the same
  key (failure must not poison a successful result);
* the stored row carries a derived ``sanitized_context_hash`` so reuse can be
  proven against the current report context instead of keying on ``report_id``
  alone.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import func, select

from app.domain.enums import AIMode, AIStatus
from app.domain.models.ai import AIAdvice
from app.domain.models.common import Page
from app.infrastructure.persistence.database import Database
from app.infrastructure.persistence.errors import (
    PersistenceIntegrityError,
    SuccessfulAdviceOverwriteError,
    translate_sqlalchemy_errors,
)
from app.infrastructure.persistence.mappers import (
    advice_from_row,
    compute_sanitized_context_hash,
    dump_model,
)
from app.infrastructure.persistence.orm import AIAdviceRow, FindingRow, ReportRow


def _ordered_advice_statement(report_id: UUID, *, mode: AIMode | None = None):
    statement = select(AIAdviceRow).where(AIAdviceRow.report_id == str(report_id))
    if mode is not None:
        statement = statement.where(AIAdviceRow.provider_mode == mode.value)
    return statement.order_by(
        AIAdviceRow.created_at.desc(),
        AIAdviceRow.inserted_at.desc(),
        AIAdviceRow.id.desc(),
    )


class SqlAIAdviceStore:
    """Synchronous AI advice store (one transaction per call)."""

    def __init__(self, database: Database) -> None:
        self._db = database

    # -- write -------------------------------------------------------------
    def save(self, advice: AIAdvice) -> AIAdvice:
        with translate_sqlalchemy_errors("ai_advice.save"), self._db.write_session() as session:
            report_row = session.get(ReportRow, str(advice.report_id))
            if report_row is None:
                raise PersistenceIntegrityError("AI advice references an unknown report")
            finding_rows = list(
                session.scalars(
                    select(FindingRow).where(FindingRow.report_id == str(advice.report_id))
                ).all()
            )
            context_hash = compute_sanitized_context_hash(report_row, finding_rows)
            existing = list(
                session.scalars(
                    select(AIAdviceRow).where(
                        AIAdviceRow.report_id == str(advice.report_id),
                        AIAdviceRow.provider_mode == advice.provider_mode.value,
                        AIAdviceRow.prompt_version == advice.prompt_version,
                    )
                ).all()
            )
            if any(row.status == AIStatus.COMPLETED.value for row in existing) and (
                advice.status is not AIStatus.COMPLETED
            ):
                raise SuccessfulAdviceOverwriteError(
                    "a failed AI advice must not replace a completed advice"
                )
            id_owner = session.get(AIAdviceRow, str(advice.id))
            if id_owner is not None and all(row.id != id_owner.id for row in existing):
                raise PersistenceIntegrityError(
                    "AI advice id is already used by a different advice entry"
                )

            if len(existing) == 1:
                self._apply(existing[0], advice, context_hash)
            elif len(existing) > 1:  # pragma: no cover - unique constraint guards this
                for row in existing:
                    session.delete(row)
                session.flush()
                session.add(self._new_row(advice, context_hash))
            else:
                session.add(self._new_row(advice, context_hash))
            session.flush()
            return advice

    # -- read --------------------------------------------------------------
    def get_latest(self, report_id: UUID, *, mode: AIMode | None = None) -> AIAdvice | None:
        with (
            translate_sqlalchemy_errors("ai_advice.get_latest"),
            self._db.session() as session,
        ):
            row = session.scalars(_ordered_advice_statement(report_id, mode=mode).limit(1)).first()
            return advice_from_row(row) if row is not None else None

    def list_by_report(
        self,
        report_id: UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[AIAdvice]:
        with (
            translate_sqlalchemy_errors("ai_advice.list_by_report"),
            self._db.session() as session,
        ):
            total = session.scalar(
                select(func.count())
                .select_from(AIAdviceRow)
                .where(AIAdviceRow.report_id == str(report_id))
            )
            rows = session.scalars(
                _ordered_advice_statement(report_id).offset((page - 1) * page_size).limit(page_size)
            ).all()
            return Page.build(
                items=tuple(advice_from_row(row) for row in rows),
                total=int(total or 0),
                page=page,
                page_size=page_size,
            )

    def find_reusable(
        self,
        report_id: UUID,
        *,
        mode: AIMode,
        prompt_version: str,
        sanitized_context_hash: str,
        model: str,
    ) -> AIAdvice | None:
        """Exact AI-cache lookup (never keyed on ``report_id`` alone).

        Requires a completed advice produced for the same mode, model, prompt
        version and sanitised report context.
        """
        with (
            translate_sqlalchemy_errors("ai_advice.find_reusable"),
            self._db.session() as session,
        ):
            row = session.scalars(
                select(AIAdviceRow)
                .where(
                    AIAdviceRow.report_id == str(report_id),
                    AIAdviceRow.provider_mode == mode.value,
                    AIAdviceRow.prompt_version == prompt_version,
                    AIAdviceRow.sanitized_context_hash == sanitized_context_hash,
                    AIAdviceRow.model == model,
                    AIAdviceRow.status == AIStatus.COMPLETED.value,
                )
                .order_by(
                    AIAdviceRow.created_at.desc(),
                    AIAdviceRow.inserted_at.desc(),
                    AIAdviceRow.id.desc(),
                )
                .limit(1)
            ).first()
            return advice_from_row(row) if row is not None else None

    def context_hash(self, report_id: UUID) -> str | None:
        """Current sanitised-context hash for a report (``None`` if unknown)."""
        with (
            translate_sqlalchemy_errors("ai_advice.context_hash"),
            self._db.session() as session,
        ):
            report_row = session.get(ReportRow, str(report_id))
            if report_row is None:
                return None
            finding_rows = list(
                session.scalars(
                    select(FindingRow).where(FindingRow.report_id == str(report_id))
                ).all()
            )
            return compute_sanitized_context_hash(report_row, finding_rows)

    # -- row helpers -------------------------------------------------------
    @staticmethod
    def _new_row(advice: AIAdvice, context_hash: str) -> AIAdviceRow:
        return AIAdviceRow(
            id=str(advice.id),
            report_id=str(advice.report_id),
            provider_mode=advice.provider_mode.value,
            prompt_version=advice.prompt_version,
            model=advice.model,
            status=advice.status.value,
            simulated=advice.simulated,
            sanitized_context_hash=context_hash,
            created_at=advice.created_at,
            inserted_at=datetime.now(tz=timezone.utc),
            payload_json=dump_model(advice),
        )

    @staticmethod
    def _apply(row: AIAdviceRow, advice: AIAdvice, context_hash: str) -> None:
        row.id = str(advice.id)
        row.provider_mode = advice.provider_mode.value
        row.prompt_version = advice.prompt_version
        row.model = advice.model
        row.status = advice.status.value
        row.simulated = advice.simulated
        row.sanitized_context_hash = context_hash
        row.created_at = advice.created_at
        row.inserted_at = datetime.now(tz=timezone.utc)
        row.payload_json = dump_model(advice)


__all__ = ["SqlAIAdviceStore"]
