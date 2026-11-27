"""In-process scan event bus backing the SSE endpoint.

Design constraints (CONTRACTS.md §6.5):

* no persistence, no ``Last-Event-ID`` replay — a reconnect reads the task state
  from the store and then streams increments;
* per-subscriber queues are bounded; a slow client loses intermediate
  ``scan.progress`` frames (the newest progress supersedes them) but never the
  terminal frame;
* terminal events close the subscription, which ends the HTTP stream;
* publishing is confined to the event loop, so no locking is required.
"""

from __future__ import annotations

import asyncio
import logging
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Final
from uuid import UUID

from app.domain.enums import ScanEventType, ScanStatus
from app.domain.models.task import ScanProgressEvent, ScanTask
from app.domain.ports.support import Clock

logger = logging.getLogger("repolens.orchestration.events")

DEFAULT_SUBSCRIBER_QUEUE_SIZE: Final[int] = 64
#: Backstop only: terminal tasks drop their sequence on completion, so this cap
#: is reached only by an abnormal number of still-running tasks.
DEFAULT_TRACKED_TASKS: Final[int] = 1024
DEFAULT_SEQUENCE_CAPACITY: Final[int] = 4096


@dataclass(slots=True, eq=False)
class EventSubscription:
    """Bounded mailbox for one SSE client (identity semantics)."""

    task_id: UUID
    max_queue_size: int = DEFAULT_SUBSCRIBER_QUEUE_SIZE
    dropped: int = 0
    _events: deque[ScanProgressEvent] = field(default_factory=deque, repr=False)
    _wakeup: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    _closed: bool = False

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def pending(self) -> int:
        return len(self._events)

    def offer(self, event: ScanProgressEvent) -> None:
        """Enqueue an event, applying the slow-client policy."""
        if self._closed:
            return
        if len(self._events) >= self.max_queue_size:
            # Progress frames are cumulative: dropping the oldest keeps the
            # stream correct. A terminal frame must always fit.
            self._events.popleft()
            self.dropped += 1
        self._events.append(event)
        self._wakeup.set()

    def pop(self) -> ScanProgressEvent | None:
        if self._events:
            return self._events.popleft()
        return None

    def close(self) -> None:
        self._closed = True
        self._wakeup.set()

    async def receive(self, timeout: float | None) -> ScanProgressEvent | None:
        """Return the next event, ``None`` on timeout, or ``None`` when closed."""
        while True:
            event = self.pop()
            if event is not None:
                return event
            if self._closed:
                return None
            self._wakeup.clear()
            if self._events:  # re-check after clearing to avoid a lost wakeup
                continue
            try:
                await asyncio.wait_for(self._wakeup.wait(), timeout)
            except TimeoutError:
                return None


class EventBus:
    """Fan-out of :class:`ScanProgressEvent` values to SSE subscribers.

    Subscription state is bounded: per-task queues are capped (slow-client
    policy), a task entry disappears as soon as its last subscriber leaves or the
    stream closes, and ``max_tracked_tasks`` is a hard backstop against a caller
    that subscribes without ever unsubscribing.
    """

    def __init__(
        self,
        *,
        subscriber_queue_size: int = DEFAULT_SUBSCRIBER_QUEUE_SIZE,
        max_tracked_tasks: int = DEFAULT_TRACKED_TASKS,
    ) -> None:
        if subscriber_queue_size < 1:
            raise ValueError("subscriber_queue_size must be >= 1")
        if max_tracked_tasks < 1:
            raise ValueError("max_tracked_tasks must be >= 1")
        self._subscriber_queue_size = subscriber_queue_size
        self._max_tracked_tasks = max_tracked_tasks
        self._subscriptions: dict[UUID, set[EventSubscription]] = {}

    # --- subscription lifecycle -------------------------------------------
    def subscribe(self, task_id: UUID) -> EventSubscription:
        self._prune_empty()
        if task_id not in self._subscriptions and len(self._subscriptions) >= (
            self._max_tracked_tasks
        ):
            oldest = next(iter(self._subscriptions))
            logger.warning(
                "event bus subscription table reached its bound; closing the oldest task",
                extra={
                    "context": {
                        "task_id": str(oldest),
                        "max_tracked_tasks": self._max_tracked_tasks,
                    }
                },
            )
            self.close(oldest)
        subscription = EventSubscription(
            task_id=task_id,
            max_queue_size=self._subscriber_queue_size,
        )
        self._subscriptions.setdefault(task_id, set()).add(subscription)
        return subscription

    def _prune_empty(self) -> None:
        """Drop task ids whose subscribers are all gone (defensive housekeeping)."""
        for task_id in [key for key, items in self._subscriptions.items() if not items]:
            self._subscriptions.pop(task_id, None)

    def unsubscribe(self, subscription: EventSubscription) -> None:
        subscriptions = self._subscriptions.get(subscription.task_id)
        if not subscriptions:
            return
        subscriptions.discard(subscription)
        if not subscriptions:
            self._subscriptions.pop(subscription.task_id, None)
        subscription.close()

    def subscriber_count(self, task_id: UUID) -> int:
        return len(self._subscriptions.get(task_id, ()))

    @property
    def total_subscribers(self) -> int:
        return sum(len(items) for items in self._subscriptions.values())

    @property
    def tracked_tasks(self) -> int:
        """Number of task ids currently holding subscription state."""
        return len(self._subscriptions)

    # --- publishing -------------------------------------------------------
    def publish(self, event: ScanProgressEvent) -> None:
        """Deliver ``event`` to every subscriber of its task."""
        subscriptions = self._subscriptions.get(event.task_id)
        if not subscriptions:
            return
        for subscription in tuple(subscriptions):
            subscription.offer(event)
        if event.is_terminal:
            self.close(event.task_id)

    def close(self, task_id: UUID) -> None:
        """Close every subscription of ``task_id`` (terminal state reached)."""
        subscriptions = self._subscriptions.pop(task_id, None)
        if not subscriptions:
            return
        for subscription in subscriptions:
            subscription.close()

    def close_all(self) -> None:
        for task_id in tuple(self._subscriptions):
            self.close(task_id)


class ScanEventPublisher:
    """Builds :class:`ScanProgressEvent` frames from the task state.

    Sequence numbers are monotonic per task and live only in memory; after a
    restart the counter resets, which is correct because there is no replay.

    The registry is **reclaimed on every terminal state** (:meth:`forget`), so a
    long-running process does not accumulate one counter per scan it ever ran.
    Nothing else is stored per task: a terminal frame is rebuilt from the
    persisted ``ScanTask`` (status, ``report_id``, ``error_code``), never from a
    historical event table (CONTRACTS.md §6.5 — no replay).
    """

    def __init__(
        self,
        *,
        bus: EventBus,
        clock: Clock,
        sequence_capacity: int = DEFAULT_SEQUENCE_CAPACITY,
    ) -> None:
        if sequence_capacity < 1:
            raise ValueError("sequence_capacity must be >= 1")
        self._bus = bus
        self._clock = clock
        self._sequence_capacity = sequence_capacity
        self._sequences: OrderedDict[UUID, int] = OrderedDict()

    @property
    def bus(self) -> EventBus:
        return self._bus

    @property
    def tracked_tasks(self) -> int:
        """Number of task ids whose sequence is still held in memory."""
        return len(self._sequences)

    def current_sequence(self, task_id: UUID) -> int:
        return self._sequences.get(task_id, 0)

    def next_sequence(self, task_id: UUID) -> int:
        sequence = self._sequences.get(task_id, 0) + 1
        self._sequences[task_id] = sequence
        self._sequences.move_to_end(task_id)
        self._evict_overflow()
        return sequence

    def forget(self, task_id: UUID) -> None:
        """Drop every in-memory trace of ``task_id``.

        Must only be called once the terminal frame has been published (and
        closed) — the SSE layer rebuilds terminal frames from the task store, so
        forgetting never removes an event a client is still waiting for.
        """
        self._sequences.pop(task_id, None)

    def _evict_overflow(self) -> None:
        """Bound the registry even if a terminal state never arrives."""
        while len(self._sequences) > self._sequence_capacity:
            evicted, _ = self._sequences.popitem(last=False)
            logger.warning(
                "event sequence registry reached its bound; evicting the oldest task",
                extra={
                    "context": {
                        "task_id": str(evicted),
                        "sequence_capacity": self._sequence_capacity,
                    }
                },
            )

    def build(
        self,
        task: ScanTask,
        *,
        event: ScanEventType | None = None,
        message: str | None = None,
        sequence: int | None = None,
    ) -> ScanProgressEvent:
        resolved_event = event or default_event_for(task.status)
        return ScanProgressEvent(
            event=resolved_event,
            task_id=task.id,
            status=task.status,
            progress=task.progress,
            sequence=self.current_sequence(task.id) if sequence is None else sequence,
            message=message,
            report_id=task.report_id,
            error_code=task.error_code,
            timestamp=self._clock.now(),
        )

    def emit(
        self,
        task: ScanTask,
        *,
        event: ScanEventType | None = None,
        message: str | None = None,
    ) -> ScanProgressEvent:
        """Publish the current task state and return the emitted frame."""
        frame = self.build(
            task,
            event=event,
            message=message,
            sequence=self.next_sequence(task.id),
        )
        self._bus.publish(frame)
        return frame

    def snapshot(self, task: ScanTask, *, sequence: int) -> ScanProgressEvent:
        """State snapshot for a (re)connecting client; never published."""
        return self.build(task, sequence=sequence)


def default_event_for(status: ScanStatus) -> ScanEventType:
    """Map a task status onto its SSE event name."""
    if status is ScanStatus.COMPLETED:
        return ScanEventType.COMPLETED
    if status is ScanStatus.PARTIAL:
        return ScanEventType.PARTIAL
    if status is ScanStatus.FAILED:
        return ScanEventType.FAILED
    if status is ScanStatus.CANCELLED:
        return ScanEventType.CANCELLED
    return ScanEventType.PROGRESS


__all__ = [
    "DEFAULT_SEQUENCE_CAPACITY",
    "DEFAULT_SUBSCRIBER_QUEUE_SIZE",
    "DEFAULT_TRACKED_TASKS",
    "EventBus",
    "EventSubscription",
    "ScanEventPublisher",
    "default_event_for",
]
