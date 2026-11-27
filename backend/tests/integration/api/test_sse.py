"""SSE: snapshot-first streaming, heartbeats, terminal close and reconnect."""

from __future__ import annotations

import json
import threading
import uuid

import pytest
from fastapi.testclient import TestClient

from tests.integration.api.conftest import submit_scan, wait_for_terminal

EVENTS_URL = "/api/v1/scans/{task_id}/events"


def parse_stream(text: str) -> tuple[list[dict], list[str]]:
    """Split an SSE body into parsed events and comment lines."""
    events: list[dict] = []
    comments: list[str] = []
    for block in text.split("\n\n"):
        if not block.strip():
            continue
        name: str | None = None
        data: list[str] = []
        for line in block.splitlines():
            if line.startswith(":"):
                comments.append(line)
            elif line.startswith("event: "):
                name = line[len("event: ") :]
            elif line.startswith("data: "):
                data.append(line[len("data: ") :])
        if name is not None:
            events.append({"event": name, "data": json.loads("\n".join(data))})
    return events, comments


@pytest.mark.integration
def test_stream_headers_and_content_type(client: TestClient, gate) -> None:
    gate.set()
    accepted = submit_scan(client)
    wait_for_terminal(client, accepted["task_id"])

    response = client.get(EVENTS_URL.format(task_id=accepted["task_id"]))

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache, no-transform"
    assert response.headers["x-accel-buffering"] == "no"


@pytest.mark.integration
def test_terminal_task_replays_one_terminal_frame(client: TestClient, gate) -> None:
    gate.set()
    accepted = submit_scan(client)
    task = wait_for_terminal(client, accepted["task_id"])

    response = client.get(EVENTS_URL.format(task_id=accepted["task_id"]))
    events, _ = parse_stream(response.text)

    assert len(events) == 1
    assert events[0]["event"] == "scan.completed"
    payload = events[0]["data"]
    assert payload["status"] == "COMPLETED"
    assert payload["progress"] == 100
    assert payload["report_id"] == task["report_id"]
    assert payload["task_id"] == accepted["task_id"]


@pytest.mark.integration
def test_failed_task_stream_reports_failure(client: TestClient, bundle, gate) -> None:
    from app.core.errors import AppError, ErrorCode

    bundle.provider.error = AppError(ErrorCode.SNAPSHOT_DOWNLOAD_FAILED)
    bundle.provider.fail_on = "fetch_snapshot"
    gate.set()
    accepted = submit_scan(client)
    task = wait_for_terminal(client, accepted["task_id"])
    assert task["status"] == "FAILED"

    events, _ = parse_stream(client.get(EVENTS_URL.format(task_id=accepted["task_id"])).text)
    assert [event["event"] for event in events] == ["scan.failed"]
    assert events[0]["data"]["error_code"] == "SNAPSHOT_DOWNLOAD_FAILED"
    assert events[0]["data"]["report_id"] is None


@pytest.mark.integration
def test_reconnect_after_terminal_is_consistent(client: TestClient, gate) -> None:
    gate.set()
    accepted = submit_scan(client)
    task = wait_for_terminal(client, accepted["task_id"])
    url = EVENTS_URL.format(task_id=accepted["task_id"])

    first, _ = parse_stream(client.get(url).text)
    second, _ = parse_stream(client.get(url).text)

    assert [event["event"] for event in first] == ["scan.completed"]
    assert [event["event"] for event in second] == ["scan.completed"]
    assert first[0]["data"]["report_id"] == second[0]["data"]["report_id"] == task["report_id"]


@pytest.mark.integration
def test_two_clients_receive_the_same_terminal_event(client: TestClient, gate) -> None:
    gate.set()
    accepted = submit_scan(client)
    task = wait_for_terminal(client, accepted["task_id"])
    url = EVENTS_URL.format(task_id=accepted["task_id"])
    results: dict[str, list[dict]] = {}

    def read(name: str) -> None:
        events, _ = parse_stream(client.get(url).text)
        results[name] = events

    threads = [threading.Thread(target=read, args=(f"client-{index}",)) for index in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert set(results) == {"client-0", "client-1"}
    for events in results.values():
        assert len(events) == 1
        assert events[0]["data"]["report_id"] == task["report_id"]


@pytest.mark.integration
def test_stream_for_unknown_task_is_a_404_envelope(client: TestClient) -> None:
    response = client.get(EVENTS_URL.format(task_id=uuid.uuid4()))

    assert response.status_code == 404
    body = response.json()
    assert body["code"] == "SCAN_NOT_FOUND"
    assert body["data"] is None


@pytest.mark.integration
def test_cancelled_task_stream_reports_cancelled(client: TestClient, gate, entered) -> None:
    accepted = submit_scan(client)
    task_id = accepted["task_id"]
    from tests.integration.api.conftest import wait_until

    wait_until(entered.is_set)
    client.post(f"/api/v1/scans/{task_id}/cancel")
    gate.set()
    task = wait_for_terminal(client, task_id)
    assert task["status"] == "CANCELLED"

    events, _ = parse_stream(client.get(EVENTS_URL.format(task_id=task_id)).text)
    assert events[-1]["event"] == "scan.cancelled"
    assert events[-1]["data"]["status"] == "CANCELLED"
    assert events[-1]["data"]["report_id"] is None


@pytest.mark.integration
def test_sse_url_matches_scan_state(client: TestClient, gate) -> None:
    gate.set()
    accepted = submit_scan(client)
    task = wait_for_terminal(client, accepted["task_id"])
    events, _ = parse_stream(client.get(EVENTS_URL.format(task_id=accepted["task_id"])).text)
    terminal = events[-1]["data"]
    assert (terminal["status"], terminal["progress"], terminal["report_id"]) == (
        task["status"],
        task["progress"],
        task["report_id"],
    )
