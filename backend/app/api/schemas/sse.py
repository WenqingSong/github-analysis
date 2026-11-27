"""SSE wire format helpers.

Frames are built from :class:`~app.domain.models.task.ScanProgressEvent`; there
is no separate SSE payload model, so the stream and the persisted task state can
never diverge.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.domain.models.task import ScanProgressEvent

SSE_CONTENT_TYPE = "text/event-stream"
SSE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


def format_sse_frame(event: ScanProgressEvent, *, event_id: int | None = None) -> str:
    """Render one SSE frame. Multi-line JSON is split into ``data:`` lines."""
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event.event.value}")
    payload = event.model_dump_json()
    for line in payload.splitlines() or [""]:
        lines.append(f"data: {line}")
    return "\n".join(lines) + "\n\n"


def heartbeat_frame(timestamp: datetime | None = None) -> str:
    """Comment frame used to keep proxies from closing idle streams."""
    moment = (timestamp or datetime.now(tz=timezone.utc)).astimezone(timezone.utc)
    return f": heartbeat {moment.isoformat(timespec='seconds').replace('+00:00', 'Z')}\n\n"


__all__ = [
    "SSE_CONTENT_TYPE",
    "SSE_HEADERS",
    "format_sse_frame",
    "heartbeat_frame",
]
