"""SSE stream assembly for one scan task.

The race between "subscribe" and "read the current state" is closed here:

1. take the publisher's current sequence ``mark``;
2. subscribe to the bus;
3. read the task from the store and emit that state as the first frame;
4. drop every queued event with ``sequence <= mark`` and every non-terminal
   event whose progress is older than the snapshot (those were published
   between the subscription and the snapshot read, so replaying them would move
   the client's progress backwards). Terminal events are never dropped.

A terminal task emits exactly one terminal frame and closes the stream, so a
reconnect never waits for an event that will never happen. Nothing is replayed
and no database session is held while streaming.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from app.application.orchestration.event_bus import EventBus, ScanEventPublisher
from app.domain.models.task import ScanProgressEvent, ScanTask
from app.domain.ports.support import Clock

TaskLoader = Callable[[UUID], Awaitable[ScanTask | None]]


@dataclass(frozen=True, slots=True)
class HeartbeatTick:
    """Idle marker; rendered as an SSE comment frame by the transport layer."""

    timestamp: datetime


EventStreamItem = ScanProgressEvent | HeartbeatTick


class TaskEventStreamer:
    """Produces the ordered SSE items of one task."""

    def __init__(
        self,
        *,
        bus: EventBus,
        publisher: ScanEventPublisher,
        clock: Clock,
        load_task: TaskLoader,
        heartbeat_seconds: float = 15.0,
    ) -> None:
        self._bus = bus
        self._publisher = publisher
        self._clock = clock
        self._load_task = load_task
        self._heartbeat_seconds = heartbeat_seconds

    async def stream(self, task_id: UUID) -> AsyncIterator[EventStreamItem]:
        mark = self._publisher.current_sequence(task_id)
        subscription = self._bus.subscribe(task_id)
        try:
            task = await self._load_task(task_id)
            if task is None:
                return
            if task.is_terminal:
                # A terminal task replays exactly one frame built from the
                # *persisted* task row (status, report_id, error_code). It never
                # depends on the publisher's in-memory history, which is released
                # when the task finishes (BE-AUD-008): reconnecting after the
                # cleanup still yields the terminal frame, then the stream ends.
                yield self._publisher.snapshot(task, sequence=mark)
                return
            snapshot = self._publisher.snapshot(task, sequence=mark)
            yield snapshot
            last_progress = snapshot.progress
            while True:
                event = await subscription.receive(self._heartbeat_seconds)
                if event is None:
                    if subscription.closed:
                        return
                    yield HeartbeatTick(self._clock.now())
                    continue
                if event.sequence <= mark:
                    continue
                if not event.is_terminal and event.progress < last_progress:
                    # Published between subscribe and the snapshot read, hence
                    # already reflected by (or older than) the first frame.
                    # Replaying it would make progress move backwards.
                    continue
                last_progress = max(last_progress, event.progress)
                yield event
                if event.is_terminal:
                    return
        except asyncio.CancelledError:  # client disconnected
            raise
        finally:
            self._bus.unsubscribe(subscription)


__all__ = ["EventStreamItem", "HeartbeatTick", "TaskEventStreamer", "TaskLoader"]
