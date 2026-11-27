"""Controlled execution boundaries.

Two kinds of work leave the event loop here:

``call_sync``
    Runs a synchronous port implementation (Scanner, ScoreEngine, aggregator,
    ``*Store``) in a worker thread. ``abandon_on_cancel=False`` is deliberate:
    when the enclosing task is cancelled the await only completes *after* the
    thread returned, so no caller can delete a snapshot directory or hand the
    concurrency slot to the next task while the thread is still touching it.

``ProcessBoundary``
    Runs a *picklable factory target* in a child process that can be killed.
    This is the only hard-stop mechanism available to Python; it is opt-in per
    scanner registration (``process_factory=...``) because it requires a
    picklable :class:`~app.domain.models.scanning.ScanContext`.

Neither boundary can kill a running Python thread. Cooperative cancellation is
the only safe mechanism for in-thread scanners and is enforced through
``ScanContext.check_budget()``.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import logging
import multiprocessing
import pickle
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import partial
from typing import Any

import anyio

from app.domain.models.scanning import CancellationToken

logger = logging.getLogger("repolens.orchestration.execution")

DEFAULT_POLL_INTERVAL_SECONDS = 0.02
DEFAULT_KILL_TIMEOUT_SECONDS = 5.0


class ThreadTracker:
    """Counts worker threads that may still touch a snapshot.

    ``asyncio`` cannot stop a running thread, and cancelling the awaiting task
    does not even wait for it (``anyio`` raises immediately). The tracker makes
    that visible: as long as ``busy`` is true, the snapshot workspace must not be
    deleted. :meth:`on_idle` hands the cleanup to whichever thread finishes last.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0
        self._idle = threading.Event()
        self._idle.set()
        self._idle_callbacks: list[Callable[[], None]] = []
        self.deferred_cleanups = 0

    @property
    def busy(self) -> bool:
        with self._lock:
            return self._active > 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def enter(self) -> None:
        with self._lock:
            self._active += 1
            self._idle.clear()

    def leave(self) -> None:
        callbacks: list[Callable[[], None]] = []
        with self._lock:
            self._active = max(self._active - 1, 0)
            if self._active == 0:
                self._idle.set()
                callbacks, self._idle_callbacks = self._idle_callbacks, []
        for callback in callbacks:
            self._run_cleanup(callback)

    async def wait_idle(self, timeout: float) -> bool:
        """Await thread drain without blocking the loop.

        Bounded on purpose: a scanner that ignores its cancellation token must
        not wedge the whole worker pool forever.
        """
        deadline = time.monotonic() + max(timeout, 0.0)
        while not self._idle.is_set():
            if time.monotonic() >= deadline:
                return False
            try:
                await asyncio.sleep(0.01)
            except asyncio.CancelledError:
                return self._idle.is_set()
        return True

    def on_idle(self, callback: Callable[[], None]) -> None:
        """Run ``callback`` once no worker thread is active anymore."""
        with self._lock:
            if self._active > 0:
                self._idle_callbacks.append(callback)
                self.deferred_cleanups += 1
                return
        self._run_cleanup(callback)

    @staticmethod
    def _run_cleanup(callback: Callable[[], None]) -> None:
        try:
            callback()
        except Exception:  # pragma: no cover - cleanup must never crash a worker
            logging.getLogger("repolens.orchestration.execution").exception(
                "deferred scan cleanup failed"
            )


async def call_sync[T](
    func: Callable[..., T],
    /,
    *args: Any,
    tracker: ThreadTracker | None = None,
    **kwargs: Any,
) -> T:
    """Run a synchronous port call off the event loop.

    With a ``tracker`` the count is released *inside the thread*, after ``func``
    returned. Cancelling the awaiting task therefore leaves ``tracker.busy``
    true for as long as the thread really runs, which is what keeps the snapshot
    workspace alive.
    """
    payload = partial(func, *args, **kwargs)
    if tracker is None:
        return await anyio.to_thread.run_sync(payload)

    tracker.enter()

    def _tracked() -> T:
        try:
            return payload()
        finally:
            tracker.leave()

    return await anyio.to_thread.run_sync(_tracked)


def _resolve_target(target: str) -> Callable[..., Any]:
    module_name, _, qualname = target.partition(":")
    if not module_name or not qualname:
        raise ValueError(f"process target must look like 'module:qualname', got {target!r}")
    resolved: Any = importlib.import_module(module_name)
    for part in qualname.split("."):
        resolved = getattr(resolved, part)
    if not callable(resolved):
        raise TypeError(f"{target!r} is not callable")
    return resolved


def _child_entry(writer: Any, target: str, args: tuple[Any, ...]) -> None:
    """Child-process entry point (module level so ``spawn`` can import it)."""
    try:
        func = _resolve_target(target)
        payload: tuple[str, Any] = ("ok", func(*args))
    except BaseException as exc:
        # The type travels separately so the parent can restore the scan
        # semantics (cancellation vs deadline vs a plain scanner failure)
        # instead of degrading every child error into ``status=failed``.
        payload = (
            "error",
            {
                "type": f"{type(exc).__module__}.{type(exc).__qualname__}",
                "message": f"{type(exc).__name__}: {exc}"[:1000],
            },
        )
    try:
        writer.send(payload)
    except Exception:  # pragma: no cover - result was not picklable
        with contextlib.suppress(Exception):
            writer.send(
                (
                    "error",
                    {
                        "type": "builtins.RuntimeError",
                        "message": "process result is not picklable",
                    },
                )
            )
    finally:
        writer.close()


@dataclass(frozen=True, slots=True)
class ProcessOutcome:
    """Result of one process-isolated call.

    ``exited`` confirms the child is gone before the caller regains control:
    the snapshot workspace it was reading is only released after that point.
    """

    ok: bool
    value: Any = None
    error: str | None = None
    error_type: str | None = None
    killed: bool = False
    exited: bool = True
    duration_ms: float = 0.0


class ProcessBoundary:
    """A killable execution boundary for work that cannot cooperate.

    The child is started with ``spawn`` so it never inherits parent locks or
    file descriptors. The blocking wait lives in a worker thread; it polls the
    cancellation token and the deadline, kills the child, joins it, and only
    then returns. Nothing outside the boundary can observe a half-dead child
    holding a snapshot directory.
    """

    def __init__(
        self,
        *,
        start_method: str = "spawn",
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
        kill_timeout: float = DEFAULT_KILL_TIMEOUT_SECONDS,
    ) -> None:
        if start_method not in multiprocessing.get_all_start_methods():
            raise ValueError(f"unsupported multiprocessing start method {start_method!r}")
        self._start_method = start_method
        self._poll_interval = poll_interval
        self._kill_timeout = kill_timeout

    async def run(
        self,
        target: str,
        args: tuple[Any, ...] = (),
        *,
        timeout: float,
        cancellation: CancellationToken | None = None,
    ) -> ProcessOutcome:
        """Execute ``module:qualname`` in a child process.

        ``killed=True`` means the child was terminated by this boundary because
        the deadline expired or cancellation was requested.
        """
        return await call_sync(self._run_blocking, target, args, timeout, cancellation)

    # --- blocking implementation (runs in a worker thread) -----------------
    def _run_blocking(
        self,
        target: str,
        args: tuple[Any, ...],
        timeout: float,
        cancellation: CancellationToken | None,
    ) -> ProcessOutcome:
        context = multiprocessing.get_context(self._start_method)
        reader, writer = context.Pipe(duplex=False)
        process = context.Process(
            target=_child_entry,
            args=(writer, target, args),
            name=f"repolens-scan:{target}",
            daemon=True,
        )
        started = time.monotonic()
        try:
            process.start()
        except (pickle.PicklingError, AttributeError, TypeError) as exc:
            writer.close()
            reader.close()
            return ProcessOutcome(
                ok=False,
                error=f"process isolation requires a picklable payload: {exc}"[:1000],
                error_type=f"{type(exc).__module__}.{type(exc).__qualname__}",
                duration_ms=(time.monotonic() - started) * 1000.0,
            )
        writer.close()
        child_pid = process.pid
        outcome = ProcessOutcome(ok=False, error="scan process produced no outcome")
        try:
            outcome = self._collect(process, reader, started, timeout, cancellation)
        finally:
            # The boundary never returns while the child may still be reading the
            # caller's snapshot workspace: kill/terminate, join, and confirm the
            # exit before control goes back to the pipeline.
            exited = self._reap(process)
            reader.close()
            if not exited:  # pragma: no cover - the OS refuses to reap the child
                logger.error(
                    "scan child process survived SIGKILL; its snapshot workspace must not "
                    "be released",
                    extra={"context": {"pid": child_pid, "target": target}},
                )
                outcome = replace(
                    outcome,
                    ok=False,
                    error=f"{outcome.error or 'scan process failed'}; process could not be reaped",
                    exited=False,
                )
            elif outcome.killed:
                logger.info(
                    "scan child process terminated by the execution boundary",
                    extra={"context": {"pid": child_pid, "target": target}},
                )
        return outcome

    def _reap(self, process: multiprocessing.process.BaseProcess) -> bool:
        """Terminate and join the child; ``True`` when it is confirmed dead."""
        if process.is_alive():
            process.kill()
        process.join(self._kill_timeout)
        if process.is_alive():  # pragma: no cover - defensive
            process.terminate()
            process.join(self._kill_timeout)
        exited = not process.is_alive()
        with contextlib.suppress(ValueError):
            process.close()
        return exited

    def _collect(
        self,
        process: multiprocessing.process.BaseProcess,
        reader: Any,
        started: float,
        timeout: float,
        cancellation: CancellationToken | None,
    ) -> ProcessOutcome:
        while True:
            if reader.poll(self._poll_interval):
                try:
                    status, payload = reader.recv()
                except EOFError:
                    return ProcessOutcome(ok=False, error="scan process exited without a result")
                duration = (time.monotonic() - started) * 1000.0
                if status == "ok":
                    return ProcessOutcome(ok=True, value=payload, duration_ms=duration)
                return ProcessOutcome(
                    ok=False,
                    error=_error_text(payload),
                    error_type=_error_type(payload),
                    duration_ms=duration,
                )
            if cancellation is not None and cancellation.is_cancelled:
                return ProcessOutcome(ok=False, error="cancelled", killed=True)
            if time.monotonic() - started >= timeout:
                return ProcessOutcome(ok=False, error="deadline exceeded", killed=True)
            if not process.is_alive() and not reader.poll(0):
                return ProcessOutcome(ok=False, error="scan process exited without a result")


def _error_text(payload: Any) -> str:
    """Normalise the child's error payload (dict in v2, plain string in v1)."""
    if isinstance(payload, dict):
        return str(payload.get("message") or "")[:1000]
    return str(payload)[:1000]


def _error_type(payload: Any) -> str | None:
    if isinstance(payload, dict):
        value = payload.get("type")
        return str(value) if value else None
    return None


__all__ = [
    "DEFAULT_KILL_TIMEOUT_SECONDS",
    "DEFAULT_POLL_INTERVAL_SECONDS",
    "ProcessBoundary",
    "ProcessOutcome",
    "call_sync",
]
