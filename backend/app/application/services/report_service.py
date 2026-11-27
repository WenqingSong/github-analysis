"""Report read model service: report, findings, score, AI advice and export.

This module is the only place where the REST layer touches persistence. AI and
export are delegated to the collaborator services owned by BE-08
(``AIAdvisorService.generate`` and the :class:`~app.domain.ports.ReportExporter`
adapters); nothing of that business is re-implemented here, and a failing
advisor can never mutate or invalidate a report.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from uuid import UUID

from app.application.orchestration.execution import call_sync
from app.core.errors import AppError, ErrorCode
from app.domain.enums import AIMode, AIStatus, ExportFormat
from app.domain.models.ai import AIAdvice
from app.domain.models.common import Page
from app.domain.models.report import Report
from app.domain.models.risk import Finding
from app.domain.models.scoring import ReadinessScore
from app.domain.ports.persistence import AIAdviceStore, FindingQuery, FindingStore, ReportStore
from app.domain.ports.support import ReportExporter

logger = logging.getLogger("repolens.services.reports")

#: Advice statuses that must surface as an HTTP error instead of a payload.
_FAILED_ADVICE_CODES: Mapping[str, ErrorCode] = {
    ErrorCode.AI_NOT_CONFIGURED.value: ErrorCode.AI_NOT_CONFIGURED,
    ErrorCode.AI_PROVIDER_FAILED.value: ErrorCode.AI_PROVIDER_FAILED,
    ErrorCode.AI_RESPONSE_INVALID.value: ErrorCode.AI_RESPONSE_INVALID,
}


@runtime_checkable
class AIAdvisor(Protocol):
    """Collaboration seam with BE-08.

    Mirrors :meth:`app.application.ai.service.AIAdvisorService.generate` so the
    real service can be injected without an adapter:

    * ``generate`` returns the stored advice, reusing a previous COMPLETED
      advice unless ``force_regenerate`` is set;
    * provider/validation failures are reported through
      ``AIAdvice.status``/``error_code`` and mapped to HTTP errors here;
    * the report itself is never modified.
    """

    async def generate(self, report: Report, *, force_regenerate: bool = False) -> AIAdvice: ...


class UnavailableAIAdvisor:
    """Default collaborator until BE-08 is assembled."""

    async def generate(self, report: Report, *, force_regenerate: bool = False) -> AIAdvice:
        del report, force_regenerate
        raise AppError(
            ErrorCode.AI_NOT_CONFIGURED,
            "AI advice service is not configured for this deployment",
        )


@dataclass(frozen=True, slots=True)
class ExportArtifact:
    """A finished export, ready to be streamed as a file response."""

    content: str
    media_type: str
    filename: str


class ReportService:
    """Read/write use cases for reports."""

    def __init__(
        self,
        *,
        reports: ReportStore,
        findings: FindingStore,
        ai_advice: AIAdviceStore,
        advisor: AIAdvisor | None = None,
        exporters: Sequence[ReportExporter] = (),
    ) -> None:
        self._reports = reports
        self._findings = findings
        self._ai_advice = ai_advice
        self._advisor: AIAdvisor = advisor or UnavailableAIAdvisor()
        self._exporters: dict[ExportFormat, ReportExporter] = {
            exporter.format: exporter for exporter in exporters
        }

    # --- reports ----------------------------------------------------------
    async def get_report(self, report_id: UUID) -> Report:
        report = await call_sync(self._reports.get, report_id)
        if report is None:
            raise AppError(ErrorCode.REPORT_NOT_FOUND)
        return report

    async def get_score(self, report_id: UUID) -> ReadinessScore:
        await self.get_report(report_id)
        score = await call_sync(self._reports.get_score, report_id)
        if score is None:
            raise AppError(ErrorCode.REPORT_NOT_FOUND)
        return score

    # --- findings ---------------------------------------------------------
    async def list_findings(self, report_id: UUID, query: FindingQuery) -> Page[Finding]:
        await self.get_report(report_id)
        return await call_sync(self._findings.list_findings, report_id, query)

    async def get_finding(self, report_id: UUID, finding_id: UUID) -> Finding:
        await self.get_report(report_id)
        finding = await call_sync(self._findings.get_finding, report_id, finding_id)
        if finding is None:
            raise AppError(ErrorCode.FINDING_NOT_FOUND)
        return finding

    # --- AI ---------------------------------------------------------------
    async def get_advice(self, report_id: UUID, *, mode: AIMode | None = None) -> AIAdvice:
        await self.get_report(report_id)
        advice = await call_sync(self._ai_advice.get_latest, report_id, mode=mode)
        if advice is None:
            raise AppError(
                ErrorCode.NOT_FOUND,
                "no AI advice exists for this report",
                details={"report_id": str(report_id)},
            )
        return advice

    async def request_advice(self, report_id: UUID, *, force_regenerate: bool = False) -> AIAdvice:
        """Generate (or reuse) AI advice. Never touches the report."""
        report = await self.get_report(report_id)
        advice = await self._advisor.generate(report, force_regenerate=force_regenerate)
        self._raise_for_failed_advice(advice)
        return advice

    @staticmethod
    def _raise_for_failed_advice(advice: AIAdvice) -> None:
        if advice.status is AIStatus.COMPLETED:
            return
        if advice.status is AIStatus.NOT_REQUESTED:
            return
        code = _FAILED_ADVICE_CODES.get(advice.error_code or "", ErrorCode.AI_PROVIDER_FAILED)
        raise AppError(
            code,
            details={"report_id": str(advice.report_id), "ai_status": advice.status.value},
        )

    # --- export -----------------------------------------------------------
    def supported_formats(self) -> tuple[ExportFormat, ...]:
        return tuple(self._exporters)

    async def export(self, report_id: UUID, fmt: ExportFormat) -> ExportArtifact:
        exporter = self._exporters.get(fmt)
        if exporter is None:
            raise AppError(ErrorCode.EXPORT_UNSUPPORTED, details={"format": fmt.value})
        report = await self.get_report(report_id)
        content = await call_sync(exporter.export, report)
        suffix = "md" if fmt is ExportFormat.markdown else "json"
        filename = f"repolens-{report.commit_sha[:7]}-{report.id}.{suffix}"
        return ExportArtifact(
            content=content,
            media_type=exporter.media_type,
            filename=filename,
        )


__all__ = [
    "AIAdvisor",
    "ExportArtifact",
    "ReportService",
    "UnavailableAIAdvisor",
]
