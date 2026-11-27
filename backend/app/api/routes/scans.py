"""Scan task routes (BE-07).

``POST /scans`` returns ``202 Accepted`` with the task id; the terminal outcome
is exposed through ``GET /scans/{id}`` and the SSE stream. A failure that
happens after the 202 never rewrites the HTTP response — it is recorded on the
task.

Dependencies are read from ``request.app.state.scan_stack`` (a
:class:`~app.application.orchestration.assembly.ScanStack`). BE-09 performs the
single line of wiring; nothing is imported from ``app.api.deps`` beyond the
request-id helper, so this module can be mounted in a local test app.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from app.api.deps import current_request_id
from app.api.schemas.common import ApiEnvelope
from app.api.schemas.scans import CreateScanRequest, ScanAcceptedData
from app.api.schemas.sse import (
    SSE_CONTENT_TYPE,
    SSE_HEADERS,
    format_sse_frame,
    heartbeat_frame,
)
from app.application.orchestration.assembly import ScanStack
from app.application.services.scan_events import HeartbeatTick
from app.core.errors import AppError, ErrorCode
from app.domain.models.task import ScanTask

router = APIRouter(tags=["scans"])


def get_scan_stack(request: Request) -> ScanStack:
    """The assembled scan subsystem attached by the application factory."""
    stack = getattr(request.app.state, "scan_stack", None)
    if not isinstance(stack, ScanStack):
        raise AppError(
            ErrorCode.INTERNAL_ERROR,
            "scan subsystem is not configured",
        )
    return stack


@router.post(
    "/scans",
    response_model=ApiEnvelope[ScanAcceptedData],
    status_code=202,
    summary="Submit a repository scan",
    description=(
        "Validates the repository URL, resolves the commit and enqueues the task. "
        "Identical submissions are merged into the running task; a cacheable "
        "complete report is reused unless force_rescan is set."
    ),
)
async def create_scan(
    payload: CreateScanRequest,
    request: Request,
) -> ApiEnvelope[ScanAcceptedData]:
    stack = get_scan_stack(request)
    accepted = await stack.orchestrator.submit(
        payload.repository_url,
        force_rescan=payload.force_rescan,
    )
    data = ScanAcceptedData(
        task_id=accepted.task.id,
        status=accepted.task.status,
        progress=accepted.task.progress,
    )
    return ApiEnvelope[ScanAcceptedData](data=data, request_id=current_request_id())


@router.get(
    "/scans/{task_id}",
    response_model=ApiEnvelope[ScanTask],
    summary="Scan task status",
    description="Current task state; completed tasks expose report_id and cache_hit.",
)
async def get_scan(task_id: UUID, request: Request) -> ApiEnvelope[ScanTask]:
    stack = get_scan_stack(request)
    task = await stack.orchestrator.get_task(task_id)
    return ApiEnvelope[ScanTask](data=task, request_id=current_request_id())


@router.post(
    "/scans/{task_id}/cancel",
    response_model=ApiEnvelope[ScanTask],
    status_code=202,
    summary="Cancel a scan task",
    description=(
        "Cooperative cancellation. Queued tasks are cancelled immediately; running "
        "tasks receive a cancellation token and reach CANCELLED once their current "
        "unit of work observes it."
    ),
)
async def cancel_scan(task_id: UUID, request: Request) -> ApiEnvelope[ScanTask]:
    stack = get_scan_stack(request)
    task = await stack.orchestrator.cancel(task_id)
    return ApiEnvelope[ScanTask](data=task, request_id=current_request_id())


@router.get(
    "/scans/{task_id}/events",
    response_class=StreamingResponse,
    summary="Scan progress (SSE)",
    description=(
        "Server-sent events for one task. The first frame is the current state, so "
        "reconnecting clients cannot miss a terminal event; a task that is already "
        "terminal closes the stream after that frame. No history replay."
    ),
    responses={
        200: {"content": {SSE_CONTENT_TYPE: {}}, "description": "Event stream"},
        404: {"description": "Task does not exist"},
    },
)
async def stream_scan_events(task_id: UUID, request: Request) -> StreamingResponse:
    stack = get_scan_stack(request)
    # Validate before the response starts so a missing task is a real 404
    # envelope instead of an empty 200 stream.
    await stack.orchestrator.get_task(task_id)

    async def frames() -> AsyncIterator[str]:
        async for item in stack.streamer.stream(task_id):
            if isinstance(item, HeartbeatTick):
                yield heartbeat_frame(item.timestamp)
            else:
                yield format_sse_frame(item, event_id=item.sequence)

    return StreamingResponse(
        frames(),
        media_type=SSE_CONTENT_TYPE,
        headers=dict(SSE_HEADERS),
    )


__all__ = ["get_scan_stack", "router"]
