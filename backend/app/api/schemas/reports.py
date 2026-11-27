"""Report DTO aliases.

Read endpoints return domain read models inside the envelope instead of
duplicating every field in a parallel DTO hierarchy; this keeps the report
contract in exactly one place (``app.domain.models.report``).
"""

from __future__ import annotations

from app.domain.models.common import Page
from app.domain.models.report import Report, ReportSummary
from app.domain.models.scoring import ReadinessScore

ReportSummaryPage = Page[ReportSummary]

__all__ = ["ReadinessScore", "Report", "ReportSummary", "ReportSummaryPage"]
