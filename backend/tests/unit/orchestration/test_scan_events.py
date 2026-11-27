"""SSE stream assembly: snapshot first, live increments, heartbeat, close.

``TestClient`` buffers the whole ASGI response, so incremental delivery is
verified on the streamer itself; the HTTP layer is covered by the terminal,
reconnect and multi-client tests in ``tests/integration/api/test_sse.py``.
"""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app.application.orchestration.event_bus import EventBus, ScanEventPublisher
from app.application.services.scan_events import HeartbeatTick, TaskEventStreamer
from app.domain.enums import ScanEventType, ScanStatus
from app.domain.models.task import ScanTask
from tests.factories.builders import make_scan_task
from tests.fakes.fakes import FakeClock


def _streamer(bus: EventBus, publisher: ScanEventPublisher, task: ScanTask | None, **kwargs):
    async def load_task(task_id: uuid.UUID) -> ScanTask | None:
        return task

    return TaskEventStreamer(
        bus=bus,
        publisher=publisher,
        clock=FakeClock(),
        load_task=load_task,
        heartbeat_seconds=0.02,
        **kwargs,
    )


@pytest.mark.unit
async def test_stream_emits_snapshot_progress_heartbeat_then_terminal() -> None:
    bus = EventBus()
    clock = FakeClock()
    publisher = ScanEventPublisher(bus=bus, clock=clock)
    running = make_scan_task(status=ScanStatus.SCANNING, progress=40)
    streamer = _streamer(bus, publisher, running)
    stream = streamer.stream(running.id)

    snapshot = await stream.__anext__()
    assert snapshot.progress == 40
    assert snapshot.event is ScanEventType.PROGRESS
    assert bus.subscriber_count(running.id) == 1

    advanced = make_scan_task(task_id=running.id, status=ScanStatus.SCANNING, progress=70)
    publisher.emit(advanced)
    live = await stream.__anext__()
    assert live.progress == 70

    idle = await stream.__anext__()
    assert isinstance(idle, HeartbeatTick)

    completed = make_scan_task(task_id=running.id, status=ScanStatus.COMPLETED)
    publisher.emit(completed)
    terminal = await stream.__anext__()
    assert terminal.event is ScanEventType.COMPLETED
    assert terminal.report_id == completed.report_id

    with pytest.raises(StopAsyncIteration):
        await stream.__anext__()
    assert bus.subscriber_count(running.id) == 0


@pytest.mark.unit
async def test_terminal_task_yields_exactly_one_frame() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    task = make_scan_task(status=ScanStatus.PARTIAL)
    stream = _streamer(bus, publisher, task).stream(task.id)

    frame = await stream.__anext__()
    assert frame.event is ScanEventType.PARTIAL
    assert frame.status is ScanStatus.PARTIAL
    assert frame.report_id == task.report_id
    with pytest.raises(StopAsyncIteration):
        await stream.__anext__()


@pytest.mark.unit
async def test_unknown_task_yields_nothing() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    stream = _streamer(bus, publisher, None).stream(uuid.uuid4())

    with pytest.raises(StopAsyncIteration):
        await stream.__anext__()


@pytest.mark.unit
async def test_events_published_before_subscription_are_not_replayed() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    task = make_scan_task(status=ScanStatus.SCANNING, progress=30)
    publisher.emit(task)  # published before any subscriber exists

    stream = _streamer(bus, publisher, task).stream(task.id)
    snapshot = await stream.__anext__()
    assert snapshot.progress == 30
    assert snapshot.sequence == publisher.current_sequence(task.id)
    await stream.aclose()
    assert bus.subscriber_count(task.id) == 0


@pytest.mark.unit
async def test_stale_frames_between_subscribe_and_snapshot_are_skipped() -> None:
    """A queued frame already superseded by the snapshot is not replayed.

    The event bus is subscribed before the task is read, so an event published
    in that window is both queued *and* reflected by the snapshot. Replaying it
    would move the client's progress backwards (80 -> 30).
    """
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    initial = make_scan_task(status=ScanStatus.SCANNING, progress=30)
    newer = make_scan_task(task_id=initial.id, status=ScanStatus.SCORING, progress=80)

    async def load_task(task_id: uuid.UUID) -> ScanTask:
        publisher.emit(initial)  # queued, then superseded by the snapshot
        return newer

    streamer = TaskEventStreamer(
        bus=bus,
        publisher=publisher,
        clock=FakeClock(),
        load_task=load_task,
        heartbeat_seconds=0.02,
    )
    stream = streamer.stream(initial.id)

    snapshot = await stream.__anext__()
    assert snapshot.status is ScanStatus.SCORING
    assert snapshot.progress == newer.progress

    advanced = make_scan_task(task_id=initial.id, status=ScanStatus.GENERATING_REPORT, progress=90)
    publisher.emit(advanced)
    frame = await stream.__anext__()
    assert frame.status is ScanStatus.GENERATING_REPORT
    assert frame.progress == advanced.progress
    await stream.aclose()


@pytest.mark.unit
async def test_client_disconnect_unsubscribes() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    task = make_scan_task(status=ScanStatus.SCANNING, progress=30)
    stream = _streamer(bus, publisher, task).stream(task.id)

    await stream.__anext__()
    assert bus.subscriber_count(task.id) == 1
    await stream.aclose()
    assert bus.subscriber_count(task.id) == 0


@pytest.mark.unit
async def test_heartbeat_interval_is_respected() -> None:
    bus = EventBus()
    publisher = ScanEventPublisher(bus=bus, clock=FakeClock())
    task = make_scan_task(status=ScanStatus.SCANNING, progress=20)
    stream = _streamer(bus, publisher, task).stream(task.id)
    await stream.__anext__()

    started = asyncio.get_running_loop().time()
    item = await stream.__anext__()
    elapsed = asyncio.get_running_loop().time() - started
    assert isinstance(item, HeartbeatTick)
    assert elapsed >= 0.015
    await stream.aclose()
