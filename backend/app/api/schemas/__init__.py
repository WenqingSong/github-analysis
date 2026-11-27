"""API DTOs (request/response contracts)."""

from __future__ import annotations

from app.api.schemas.ai import CreateAIAdviceRequest
from app.api.schemas.common import SUCCESS_CODE, SUCCESS_MESSAGE, ApiEnvelope
from app.api.schemas.findings import FindingPage, FindingQueryParams
from app.api.schemas.health import ComponentCheck, GitleaksCheck, HealthChecks, HealthDTO
from app.api.schemas.reports import ReadinessScore, Report, ReportSummary, ReportSummaryPage
from app.api.schemas.scans import CreateScanRequest, ScanAcceptedData
from app.api.schemas.sse import (
    SSE_CONTENT_TYPE,
    SSE_HEADERS,
    format_sse_frame,
    heartbeat_frame,
)

__all__ = [
    "SSE_CONTENT_TYPE",
    "SSE_HEADERS",
    "SUCCESS_CODE",
    "SUCCESS_MESSAGE",
    "ApiEnvelope",
    "ComponentCheck",
    "CreateAIAdviceRequest",
    "CreateScanRequest",
    "FindingPage",
    "FindingQueryParams",
    "GitleaksCheck",
    "HealthChecks",
    "HealthDTO",
    "ReadinessScore",
    "Report",
    "ReportSummary",
    "ReportSummaryPage",
    "ScanAcceptedData",
    "format_sse_frame",
    "heartbeat_frame",
]
