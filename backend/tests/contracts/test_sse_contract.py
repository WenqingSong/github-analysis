"""SSE event contract: names, frame format and terminal requirements."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.api.schemas.sse import (
    SSE_CONTENT_TYPE,
    SSE_HEADERS,
    format_sse_frame,
    heartbeat_frame,
)
from app.domain.enums import ScanEventType, ScanStatus
from app.domain.models import ScanProgressEvent
from tests.factories import FIXED_TIME


def _event(**overrides: object) -> ScanProgressEvent:
    base: dict[str, object] = {
        "event": ScanEventType.PROGRESS,
        "task_id": uuid.uuid4(),
        "status": ScanStatus.SCANNING,
        "progress": 45,
        "sequence": 3,
        "message": "scanning",
        "timestamp": FIXED_TIME,
    }
    base.update(overrides)
    return ScanProgressEvent(**base)


def test_content_type_and_headers() -> None:
    assert SSE_CONTENT_TYPE == "text/event-stream"
    assert SSE_HEADERS["Cache-Control"].startswith("no-cache")
    assert SSE_HEADERS["X-Accel-Buffering"] == "no"


def test_progress_frame_format() -> None:
    event = _event()
    frame = format_sse_frame(event, event_id=7)
    assert frame.endswith("\n\n")
    lines = frame.strip().split("\n")
    assert lines[0] == "id: 7"
    assert lines[1] == "event: scan.progress"
    data_line = next(line for line in lines if line.startswith("data: "))
    payload = json.loads(data_line[len("data: ") :])
    assert payload["progress"] == 45
    assert payload["task_id"] == str(event.task_id)


def test_completed_event_requires_report_id() -> None:
    with pytest.raises(ValidationError):
        _event(
            event=ScanEventType.COMPLETED,
            status=ScanStatus.COMPLETED,
            progress=100,
        )


def test_partial_event_requires_report_id() -> None:
    with pytest.raises(ValidationError):
        _event(event=ScanEventType.PARTIAL, status=ScanStatus.PARTIAL, progress=100)


def test_failed_event_requires_error_code() -> None:
    with pytest.raises(ValidationError):
        _event(event=ScanEventType.FAILED, status=ScanStatus.FAILED)


def test_terminal_events_are_flagged() -> None:
    report_id = uuid.uuid4()
    completed = _event(
        event=ScanEventType.COMPLETED,
        status=ScanStatus.COMPLETED,
        progress=100,
        report_id=report_id,
    )
    assert completed.is_terminal is True
    assert completed.report_id == report_id
    assert _event().is_terminal is False


def test_progress_bounds() -> None:
    with pytest.raises(ValidationError):
        _event(progress=101)
    with pytest.raises(ValidationError):
        _event(progress=-1)


def test_heartbeat_frame() -> None:
    frame = heartbeat_frame(datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc))
    assert frame.startswith(": heartbeat ")
    assert frame.endswith("\n\n")
