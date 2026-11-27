"""Report routes (BE-07).

Every JSON response is wrapped in :class:`ApiEnvelope`. The export endpoint is
the single documented exception: it returns a real file with a media type and a
download header instead of an envelope.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response

from app.api.deps import current_request_id
from app.api.routes.scans import get_scan_stack
from app.api.schemas.ai import CreateAIAdviceRequest
from app.api.schemas.common import ApiEnvelope
from app.api.schemas.findings import FindingPage, FindingQueryParams
from app.domain.enums import AIMode, ExportFormat
from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report
from app.domain.models.risk import Finding
from app.domain.models.scoring import ReadinessScore

router = APIRouter(tags=["reports"])


@router.get(
    "/reports/{report_id}",
    response_model=ApiEnvelope[Report],
    summary="Full report",
)
async def get_report(report_id: UUID, request: Request) -> ApiEnvelope[Report]:
    report = await get_scan_stack(request).reports.get_report(report_id)
    return ApiEnvelope[Report](data=report, request_id=current_request_id())


@router.get(
    "/reports/{report_id}/findings",
    response_model=ApiEnvelope[FindingPage],
    summary="Report findings (paginated)",
    description="Ordered by severity, confidence, path and rule id; filterable.",
)
async def list_findings(
    report_id: UUID,
    request: Request,
    params: Annotated[FindingQueryParams, Query()],
) -> ApiEnvelope[FindingPage]:
    page = await get_scan_stack(request).reports.list_findings(
        report_id,
        params.to_domain(),
    )
    return ApiEnvelope[FindingPage](data=page, request_id=current_request_id())


@router.get(
    "/reports/{report_id}/findings/{finding_id}",
    response_model=ApiEnvelope[Finding],
    summary="Single finding",
)
async def get_finding(
    report_id: UUID,
    finding_id: UUID,
    request: Request,
) -> ApiEnvelope[Finding]:
    finding = await get_scan_stack(request).reports.get_finding(report_id, finding_id)
    return ApiEnvelope[Finding](data=finding, request_id=current_request_id())


@router.get(
    "/reports/{report_id}/score",
    response_model=ApiEnvelope[ReadinessScore],
    summary="Readiness score",
)
async def get_score(report_id: UUID, request: Request) -> ApiEnvelope[ReadinessScore]:
    score = await get_scan_stack(request).reports.get_score(report_id)
    return ApiEnvelope[ReadinessScore](data=score, request_id=current_request_id())


@router.post(
    "/reports/{report_id}/ai",
    response_model=ApiEnvelope[AIAdvice],
    summary="Generate AI remediation advice",
    description=(
        "Delegates to the AI advisor service. AI failures never alter the report; "
        "they surface as AI_NOT_CONFIGURED / AI_PROVIDER_FAILED / AI_RESPONSE_INVALID."
    ),
)
async def request_ai_advice(
    report_id: UUID,
    request: Request,
    payload: CreateAIAdviceRequest | None = None,
) -> ApiEnvelope[AIAdvice]:
    body = payload or CreateAIAdviceRequest()
    advice = await get_scan_stack(request).reports.request_advice(
        report_id,
        force_regenerate=body.force_regenerate,
    )
    return ApiEnvelope[AIAdvice](data=advice, request_id=current_request_id())


@router.get(
    "/reports/{report_id}/ai",
    response_model=ApiEnvelope[AIAdvice],
    summary="Latest AI advice",
)
async def get_ai_advice(
    report_id: UUID,
    request: Request,
    mode: AIMode | None = None,
) -> ApiEnvelope[AIAdvice]:
    advice = await get_scan_stack(request).reports.get_advice(report_id, mode=mode)
    return ApiEnvelope[AIAdvice](data=advice, request_id=current_request_id())


@router.get(
    "/reports/{report_id}/export",
    response_class=Response,
    summary="Export a report",
    description="File download (json or markdown). Not wrapped in the API envelope.",
    responses={
        200: {"content": {"application/json": {}, "text/markdown": {}}},
        404: {"description": "Report does not exist"},
        422: {"description": "Unsupported export format"},
    },
)
async def export_report(
    report_id: UUID,
    request: Request,
    format: ExportFormat = ExportFormat.json,
) -> Response:
    artifact = await get_scan_stack(request).reports.export(report_id, format)
    return Response(
        content=artifact.content,
        media_type=artifact.media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{artifact.filename}"',
        },
    )


__all__ = ["router"]
