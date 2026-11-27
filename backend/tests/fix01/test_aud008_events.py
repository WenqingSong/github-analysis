"""BE-AUD-008 — the event publisher must not accumulate per-task state.

The cleanup is only allowed *after* the terminal frame was offered to every
subscriber; reconnecting to a terminal task rebuilds the frame from the persisted
task row, so nothing depends on a growing in-memory event table.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.application.orchestration.event_bus import EventBus, ScanEventPublisher
from app.application.services.scan_events import TaskEventStreamer
from app.domain.enums import ScanEventType, ScanStatus
from tests.factories.builders import make_scan_task
from tests.fakes.fakes import FakeClock
from tests.fix01.support import (
    ScriptedScanner,
    build_app,
    make_settings,
    submit_scan,
    wait_terminal,
)
from tests.integration.assembly.support import components_of

# ---------------------------------------------------------------------------
# Unit level: delivery before cleanup, bounded registries, terminal replay
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_terminal_frame_is_delivered_to_every_subscriber_before_cleanup() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    task_id = uuid.uuid4()
    first = bus.subscribe(task_id)
    second = bus.subscribe(task_id)

    running = make_scan_task(task_id=task_id, status=ScanStatus.SCANNING, progress=40)
    publisher.emit(running)
    terminal = make_scan_task(task_id=task_id, status=ScanStatus.COMPLETED)
    publisher.emit(terminal, event=ScanEventType.COMPLETED)
    assert publisher.current_sequence(task_id) == 2

    # The publisher may only clean up now: the terminal frame is already queued.
    publisher.forget(task_id)
    assert publisher.tracked_tasks == 0
    assert publisher.current_sequence(task_id) == 0

    for subscription in (first, second):
        received = []
        while (event := subscription.pop()) is not None:
            received.append(event)
        assert [event.sequence for event in received] == [1, 2]
        assert received[-1].event is ScanEventType.COMPLETED
        assert received[-1].report_id == terminal.report_id
    assert bus.tracked_tasks == 0


@pytest.mark.unit
async def test_terminal_subscription_after_cleanup_is_rebuilt_from_the_task() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    task = make_scan_task(status=ScanStatus.COMPLETED)

    # Consume and release the history exactly like a finished scan does.
    publisher.emit(make_scan_task(task_id=task.id, status=ScanStatus.SCANNING, progress=40))
    publisher.emit(task, event=ScanEventType.COMPLETED)
    publisher.forget(task.id)
    assert publisher.current_sequence(task.id) == 0

    async def load_task(task_id: uuid.UUID):
        return task if task_id == task.id else None

    streamer = TaskEventStreamer(
        bus=bus,
        publisher=publisher,
        clock=FakeClock(),
        load_task=load_task,
        heartbeat_seconds=0.02,
    )
    stream = streamer.stream(task.id)
    frame = await stream.__anext__()
    assert frame.event is ScanEventType.COMPLETED
    assert frame.status is ScanStatus.COMPLETED
    assert frame.report_id == task.report_id
    with pytest.raises(StopAsyncIteration):
        await stream.__anext__()
    assert bus.tracked_tasks == 0


@pytest.mark.unit
def test_sequence_registry_is_bounded() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock(), sequence_capacity=3)
    task_ids = [uuid.uuid4() for _ in range(10)]
    for task_id in task_ids:
        publisher.emit(make_scan_task(task_id=task_id, status=ScanStatus.SCANNING, progress=10))

    assert publisher.tracked_tasks == 3
    # The newest tasks are still tracked; the oldest ones were evicted.
    assert publisher.current_sequence(task_ids[-1]) == 1
    assert publisher.current_sequence(task_ids[0]) == 0


@pytest.mark.unit
def test_subscription_state_is_bounded() -> None:
    bus = EventBus(max_tracked_tasks=2)
    subscriptions = [bus.subscribe(uuid.uuid4()) for _ in range(5)]
    assert bus.tracked_tasks <= 2
    assert bus.total_subscribers <= 2
    assert subscriptions[0].closed, "the oldest subscription was closed instead of growing"


@pytest.mark.unit
def test_a_late_event_after_cleanup_is_not_buffered() -> None:
    """A leftover publisher call must not resurrect per-task state."""
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    task = make_scan_task(status=ScanStatus.COMPLETED)
    publisher.emit(task, event=ScanEventType.COMPLETED)
    publisher.forget(task.id)
    assert publisher.tracked_tasks == 0

    # A late emit only restarts a bounded counter; it never resurrects history
    # and the terminal publish closes the (nonexistent) subscription entry again.
    late = publisher.emit(task, event=ScanEventType.COMPLETED)
    assert late.sequence == 1
    publisher.forget(task.id)
    assert publisher.tracked_tasks == 0
    assert bus.tracked_tasks == 0


@pytest.mark.unit
def test_event_bus_drops_empty_task_entries() -> None:
    bus = EventBus()
    task_id = uuid.uuid4()
    subscription = bus.subscribe(task_id)
    assert bus.tracked_tasks == 1
    bus.unsubscribe(subscription)
    assert bus.tracked_tasks == 0
    bus.unsubscribe(subscription)  # idempotent
    assert bus.tracked_tasks == 0


# ---------------------------------------------------------------------------
# Application level: finished tasks leave no state behind
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_finished_scans_leave_no_publisher_state(tmp_path):
    settings = make_settings(tmp_path)
    app = build_app(settings, scanners=[ScriptedScanner(delays=(0.0,))])
    with TestClient(app) as client:
        stack = components_of(client).stack
        task_ids = []
        for _ in range(3):
            accepted = submit_scan(client, force_rescan=True)
            task = wait_terminal(client, accepted["task_id"])
            assert task["status"] == "COMPLETED", task
            task_ids.append(accepted["task_id"])

        assert stack.publisher.tracked_tasks == 0, task_ids
        assert stack.publisher._sequences == {}
        assert stack.events.tracked_tasks == 0

        # A terminal task replays exactly one terminal frame after the cleanup.
        response = client.get(f"/api/v1/scans/{task_ids[-1]}/events")
        assert response.status_code == 200
        assert "event: scan.completed" in response.text
        assert response.text.count("event: ") == 1
        assert stack.publisher.tracked_tasks == 0
        assert stack.events.tracked_tasks == 0


@pytest.mark.integration
def test_cache_hit_terminal_task_is_not_tracked(tmp_path):
    settings = make_settings(tmp_path)
    app = build_app(settings, scanners=[ScriptedScanner(delays=(0.0,))])
    with TestClient(app) as client:
        stack = components_of(client).stack
        first = submit_scan(client)
        assert wait_terminal(client, first["task_id"])["status"] == "COMPLETED"

        cached = submit_scan(client)  # same commit, no force_rescan
        task = wait_terminal(client, cached["task_id"])
        assert task["cache_hit"] is True
        assert task["status"] == "COMPLETED"
        assert stack.publisher.tracked_tasks == 0
