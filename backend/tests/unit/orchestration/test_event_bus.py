"""Event bus and event publisher behaviour (SSE infrastructure)."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app.application.orchestration.event_bus import (
    EventBus,
    ScanEventPublisher,
    default_event_for,
)
from app.domain.enums import ScanEventType, ScanStatus
from app.domain.models.task import ScanProgressEvent, ScanTask
from tests.factories.builders import FIXED_TIME, make_scan_task
from tests.fakes.fakes import FakeClock


def _event(task_id: uuid.UUID, sequence: int, *, progress: int = 10) -> ScanProgressEvent:
    return ScanProgressEvent(
        event=ScanEventType.PROGRESS,
        task_id=task_id,
        status=ScanStatus.SCANNING,
        progress=progress,
        sequence=sequence,
        timestamp=FIXED_TIME,
    )


def _terminal(task_id: uuid.UUID, sequence: int, report_id: uuid.UUID) -> ScanProgressEvent:
    return ScanProgressEvent(
        event=ScanEventType.COMPLETED,
        task_id=task_id,
        status=ScanStatus.COMPLETED,
        progress=100,
        sequence=sequence,
        report_id=report_id,
        timestamp=FIXED_TIME,
    )


@pytest.mark.unit
async def test_publish_fans_out_to_every_subscriber() -> None:
    bus = EventBus()
    task_id = uuid.uuid4()
    first = bus.subscribe(task_id)
    second = bus.subscribe(task_id)
    assert bus.subscriber_count(task_id) == 2

    bus.publish(_event(task_id, 1))
    assert first.pop() is not None
    assert second.pop() is not None


@pytest.mark.unit
async def test_publish_ignores_tasks_without_subscribers() -> None:
    bus = EventBus()
    bus.publish(_event(uuid.uuid4(), 1))
    assert bus.total_subscribers == 0


@pytest.mark.unit
async def test_slow_client_drops_oldest_progress_but_keeps_terminal() -> None:
    bus = EventBus(subscriber_queue_size=2)
    task_id = uuid.uuid4()
    subscription = bus.subscribe(task_id)

    for sequence in range(1, 6):
        bus.publish(_event(task_id, sequence, progress=10 + sequence))
    assert subscription.dropped == 3

    terminal = _terminal(task_id, 6, uuid.uuid4())
    bus.publish(terminal)

    received = []
    while (event := subscription.pop()) is not None:
        received.append(event)
    assert [event.sequence for event in received] == [5, 6]
    assert received[-1].is_terminal


@pytest.mark.unit
async def test_terminal_event_is_delivered_then_closes_the_subscription() -> None:
    bus = EventBus()
    task_id = uuid.uuid4()
    subscription = bus.subscribe(task_id)
    bus.publish(_terminal(task_id, 1, uuid.uuid4()))

    assert subscription.closed
    assert bus.subscriber_count(task_id) == 0
    delivered = await subscription.receive(0.01)
    assert delivered is not None
    assert delivered.is_terminal
    # Nothing follows the terminal frame.
    assert await subscription.receive(0.01) is None


@pytest.mark.unit
async def test_close_unblocks_receivers_and_unsubscribe_is_idempotent() -> None:
    bus = EventBus()
    task_id = uuid.uuid4()
    subscription = bus.subscribe(task_id)

    async def close_soon() -> None:
        await asyncio.sleep(0)
        bus.close(task_id)

    closer = asyncio.create_task(close_soon())
    assert await subscription.receive(1.0) is None
    await closer
    assert subscription.closed

    bus.unsubscribe(subscription)
    bus.unsubscribe(subscription)
    assert bus.subscriber_count(task_id) == 0


@pytest.mark.unit
async def test_receive_times_out_without_events() -> None:
    bus = EventBus()
    subscription = bus.subscribe(uuid.uuid4())
    assert await subscription.receive(0.01) is None
    assert not subscription.closed


@pytest.mark.unit
async def test_publisher_sequences_are_monotonic_and_snapshots_do_not_advance() -> None:
    bus = EventBus()
    clock = FakeClock()
    publisher = ScanEventPublisher(bus=bus, clock=clock)
    task = make_scan_task(status=ScanStatus.SCANNING, progress=40)

    first = publisher.emit(task)
    second = publisher.emit(task)
    assert (first.sequence, second.sequence) == (1, 2)
    assert publisher.current_sequence(task.id) == 2

    snapshot = publisher.snapshot(task, sequence=publisher.current_sequence(task.id))
    assert snapshot.sequence == 2
    assert publisher.current_sequence(task.id) == 2

    publisher.forget(task.id)
    assert publisher.current_sequence(task.id) == 0


@pytest.mark.unit
@pytest.mark.parametrize(
    ("status", "event"),
    [
        (ScanStatus.COMPLETED, ScanEventType.COMPLETED),
        (ScanStatus.PARTIAL, ScanEventType.PARTIAL),
        (ScanStatus.FAILED, ScanEventType.FAILED),
        (ScanStatus.CANCELLED, ScanEventType.CANCELLED),
        (ScanStatus.QUEUED, ScanEventType.PROGRESS),
    ],
)
def test_default_event_for_status(status: ScanStatus, event: ScanEventType) -> None:
    assert default_event_for(status) is event


@pytest.mark.unit
async def test_terminal_event_requires_matching_payload() -> None:
    task = make_scan_task(status=ScanStatus.FAILED)
    assert isinstance(task, ScanTask)
    event = ScanProgressEvent(
        event=ScanEventType.FAILED,
        task_id=task.id,
        status=task.status,
        progress=task.progress,
        sequence=1,
        error_code=task.error_code,
        timestamp=FIXED_TIME,
    )
    assert event.is_terminal
