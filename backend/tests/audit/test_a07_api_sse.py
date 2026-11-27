"""A07 — REST/SSE black-box behaviour (CONTRACTS §6.5).

The SSE tests use a scripted scanner so that the stream is observable while the
scan is still running.
"""

from __future__ import annotations

import json
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.application.orchestration.event_bus import EventBus
from app.core.clock import SystemClock
from app.domain.enums import EngineStatus, RiskCategory, ScannerStatus
from app.domain.models.scanning import CoverageContribution, ScannerResult
from app.domain.models.task import ScanProgressEvent
from app.main import create_app
from tests.audit.support import components_factory, fast_limits
from tests.integration.assembly.support import (
    NORMAL_REPO,
    components_of,
    get_task,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)

API = "/api/v1"
FILES = {
    "README.md": (
        "# Stream\n\n## Installation\n\npip install -r requirements.txt\n\n## Usage\n\npython app.py\n"
    ),
    "requirements.txt": "requests==2.32.0\n",
    "app.py": "print('stream')\n",
}


class SlowScanner:
    category = RiskCategory.COMPLETENESS
    version = "1.0.0"
    scanner_id = "slow-audit"

    def __init__(self, delay: float = 1.5) -> None:
        self._delay = delay

    def scan(self, context) -> ScannerResult:
        end = time.monotonic() + self._delay
        while time.monotonic() < end:
            context.check_budget()
            time.sleep(0.02)
        return ScannerResult(
            scanner_id=self.scanner_id,
            scanner_version=self.version,
            category=self.category,
            status=ScannerStatus.success,
            coverage=CoverageContribution(
                files_considered=1,
                files_scanned=1,
                engine_statuses={"builtin": EngineStatus.OK},
            ),
        )


def _slow_app(settings, *, heartbeat: float = 15.0):
    return create_app(
        settings,
        components_factory=components_factory(
            files=FILES,
            scanners=[SlowScanner()],
            limits=fast_limits(
                max_concurrent=1,
                heartbeat_seconds=heartbeat,
                shutdown_grace_seconds=3.0,
            ),
        ),
    )


def _parse_sse(text: str) -> list[dict]:
    """Split an SSE body into frames: ``{event, id, data, comment}``."""
    frames: list[dict] = []
    for block in text.split("\n\n"):
        if not block.strip():
            continue
        frame: dict[str, object] = {"comment": None, "event": None, "id": None, "data": None}
        for line in block.splitlines():
            if line.startswith(":"):
                frame["comment"] = line[1:].strip()
            elif line.startswith("event:"):
                frame["event"] = line[len("event:") :].strip()
            elif line.startswith("id:"):
                frame["id"] = int(line[len("id:") :].strip())
            elif line.startswith("data:"):
                raw = line[len("data:") :].strip()
                frame["data"] = json.loads(raw)
        frames.append(frame)
    return frames


@pytest.fixture(scope="module")
def finished_scan(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("a07")
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        task, report = scan_once(client)
        yield client, settings, task, report


def test_rest_contract_roundtrip(finished_scan):
    client, _, task, report = finished_scan
    assert client.get(f"{API}/scans/{task['id']}").status_code == 200
    assert client.get(f"{API}/reports/{report['id']}/score").json()["data"] == report["score"]
    page = client.get(f"{API}/reports/{report['id']}/findings").json()["data"]
    assert page["total"] == len(report["findings"])
    if page["items"]:
        finding = page["items"][0]
        assert finding["evidence"]
        assert all(item["redacted"] is True for item in finding["evidence"])


def test_sse_terminal_replay_headers_and_single_frame(finished_scan):
    client, _, task, _ = finished_scan
    response = client.get(f"{API}/scans/{task['id']}/events")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "no-cache" in response.headers["cache-control"]
    assert response.headers["x-accel-buffering"] == "no"
    frames = _parse_sse(response.text)
    assert len(frames) == 1
    assert frames[0]["event"] == "scan.completed"
    assert frames[0]["data"]["status"] == "COMPLETED"
    assert frames[0]["data"]["report_id"] == task["report_id"]
    assert frames[0]["data"]["progress"] == 100


def test_sse_unknown_task_is_a_404_envelope(finished_scan):
    client, _, _, _ = finished_scan
    response = client.get(f"{API}/scans/{uuid4()}/events")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["code"] == "SCAN_NOT_FOUND"


def test_sse_streams_a_running_scan_to_a_terminal_frame(tmp_path):
    settings = make_settings(tmp_path)
    app = _slow_app(settings)
    with TestClient(app) as client:
        accepted = submit_scan(client)
        # Wait until the scan has started so the subscription is a real one.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if get_task(client, accepted["task_id"])["status"] == "SCANNING":
                break
            time.sleep(0.02)
        response = client.get(f"{API}/scans/{accepted['task_id']}/events")
        frames = _parse_sse(response.text)
        events = [frame for frame in frames if frame["event"]]
        assert events, frames
        assert events[0]["event"] in {"scan.progress", "scan.started"}
        assert events[-1]["event"] == "scan.completed"
        assert events[-1]["data"]["report_id"]
        progress = [frame["data"]["progress"] for frame in events]
        assert progress == sorted(progress)
        sequences = [frame["id"] for frame in frames if frame["id"] is not None]
        assert sequences == sorted(sequences)
        assert len(set(sequences)) == len(sequences)
        # The subscription is released once the stream ends.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if components_of(client).stack.events.total_subscribers == 0:
                break
            time.sleep(0.02)
        assert components_of(client).stack.events.total_subscribers == 0


def test_sse_emits_heartbeats_for_idle_streams(tmp_path):
    settings = make_settings(tmp_path)
    app = _slow_app(settings, heartbeat=0.2)
    with TestClient(app) as client:
        accepted = submit_scan(client)
        response = client.get(f"{API}/scans/{accepted['task_id']}/events")
        frames = _parse_sse(response.text)
        assert any(
            frame["comment"] and frame["comment"].startswith("heartbeat") for frame in frames
        ), frames
        assert frames[-1]["event"] == "scan.completed"


def test_sse_does_not_block_the_api_while_streaming(tmp_path):
    settings = make_settings(tmp_path)
    app = _slow_app(settings)
    with TestClient(app) as client:
        accepted = submit_scan(client)
        started = time.monotonic()
        with client.stream("GET", f"{API}/scans/{accepted['task_id']}/events") as response:
            assert response.status_code == 200
            # While the stream is open, an ordinary request must still be served.
            health = client.get(f"{API}/health")
            assert health.status_code == 200
            assert time.monotonic() - started < 5
            for _ in response.iter_lines():
                pass


def test_event_bus_fans_out_to_several_subscribers():
    bus = EventBus()
    first = bus.subscribe(uuid4())
    second = bus.subscribe(first.task_id)
    event = ScanProgressEvent(
        event="scan.completed",
        task_id=first.task_id,
        status="COMPLETED",
        progress=100,
        sequence=5,
        report_id=uuid4(),
        timestamp=SystemClock().now(),
    )
    bus.publish(event)
    assert first.pending == 1
    assert second.pending == 1
    assert first.pop() == event
    assert second.pop() == event
    assert bus.total_subscribers == 0


def test_event_bus_slow_subscriber_never_loses_the_terminal_frame():
    bus = EventBus(subscriber_queue_size=4)
    subscription = bus.subscribe(uuid4())
    for index in range(10):
        bus.publish(
            ScanProgressEvent(
                event="scan.progress",
                task_id=subscription.task_id,
                status="SCANNING",
                progress=min(30 + index, 90),
                sequence=index,
                timestamp=SystemClock().now(),
            )
        )
    terminal = ScanProgressEvent(
        event="scan.completed",
        task_id=subscription.task_id,
        status="COMPLETED",
        progress=100,
        sequence=99,
        report_id=uuid4(),
        timestamp=SystemClock().now(),
    )
    bus.publish(terminal)
    drained = []
    while (item := subscription.pop()) is not None:
        drained.append(item)
    assert drained[-1] == terminal
    assert len(drained) <= 5


def test_reconnect_after_terminal_still_receives_the_terminal_frame(tmp_path):
    settings = make_settings(tmp_path)
    app = _slow_app(settings)
    with TestClient(app) as client:
        accepted = submit_scan(client)
        wait_for_terminal(client, accepted["task_id"], timeout=20)
        first = _parse_sse(client.get(f"{API}/scans/{accepted['task_id']}/events").text)
        second = _parse_sse(client.get(f"{API}/scans/{accepted['task_id']}/events").text)
        assert [frame["event"] for frame in first] == ["scan.completed"]
        assert [frame["event"] for frame in second] == ["scan.completed"]


def test_client_disconnect_releases_the_subscription(tmp_path):
    settings = make_settings(tmp_path)
    app = _slow_app(settings)
    with TestClient(app) as client:
        accepted = submit_scan(client)
        with client.stream("GET", f"{API}/scans/{accepted['task_id']}/events") as response:
            assert response.status_code == 200
            next(response.iter_lines())
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if components_of(client).stack.events.total_subscribers == 0:
                break
            time.sleep(0.02)
        assert components_of(client).stack.events.total_subscribers == 0


def test_internal_error_response_carries_the_request_id_header(tmp_path):
    """CONTRACTS §6.1: the ``X-Request-ID`` header is always present.

    A corruption that fails the read closed triggers the catch-all 500 handler.
    That response must still be correlatable with the logs, which is exactly
    when the header matters most.
    """
    import sqlite3

    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        _, report = scan_once(client)
        path = settings.database_url.removeprefix("sqlite:///")
        with sqlite3.connect(path) as connection:
            connection.execute("DELETE FROM report_scores WHERE report_id = ?", (report["id"],))
            connection.commit()

        response = client.get(f"{API}/reports/{report['id']}")
        assert response.status_code == 500
        payload = response.json()
        assert payload["code"] == "INTERNAL_ERROR"
        assert "X-Request-ID" in response.headers, response.headers
        assert payload["request_id"] == response.headers["X-Request-ID"]
