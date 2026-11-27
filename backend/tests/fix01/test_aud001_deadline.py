"""BE-AUD-001 — the scan deadline must be enforced without scanner cooperation.

The scanner used here never calls ``ScanContext.check_budget()``. Nothing about
its cooperation may decide whether the task times out: an independent watchdog
fails the task at ``timeout + grace`` with the frozen ``SCAN_TIMEOUT`` code, and
the physical execution stays accounted for (worker slot + snapshot) until the
thread really returned.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.fix01.support import (
    REPO_A,
    REPO_B,
    REPO_C,
    REPO_D,
    ScriptedScanner,
    build_app,
    get_task,
    limits,
    make_settings,
    submit_scan,
    wait_status,
    wait_terminal,
    wait_until,
    work_leftovers,
)
from tests.integration.assembly.support import components_of

pytestmark = pytest.mark.integration


def _snapshot_dirs(settings) -> list[Path]:
    base = Path(settings.work_dir) / "snapshots"
    return sorted(base.iterdir()) if base.is_dir() else []


def test_non_cooperative_scanner_fails_with_scan_timeout(tmp_path):
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(30.0,), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(timeout_seconds=1, deadline_grace_seconds=0.5),
    )
    with TestClient(app) as client:
        accepted = submit_scan(client)
        task_id = accepted["task_id"]
        wait_status(client, task_id, {"SCANNING"})

        started = time.monotonic()
        task = wait_status(client, task_id, {"FAILED"}, timeout=8.0)
        elapsed = time.monotonic() - started

        assert task["error_code"] == "SCAN_TIMEOUT", task
        assert task["report_id"] is None, task
        assert task["finished_at"] is not None
        # timeout (1 s) + watchdog grace (0.5 s) + scheduling slack.
        assert elapsed < 3.0, f"the watchdog took {elapsed:.2f}s to fail the task"
        assert scanner.completions == 0, "the runaway scanner must not have finished"

        # The terminal state is not resurrected by the still-running thread.
        for _ in range(10):
            time.sleep(0.05)
            assert get_task(client, task_id)["status"] == "FAILED"

        assert _snapshot_dirs(settings), "the snapshot is still owned by the running thread"

        # Release the runaway thread so the app can shut down cleanly.
        scanner.stop_requested.set()
        wait_until(lambda: scanner.exited.is_set(), message="scanner thread never returned")
        wait_until(lambda: _snapshot_dirs(settings) == [], message="snapshot was never released")

    assert work_leftovers(settings) == []


def test_capacity_is_not_released_while_the_thread_still_runs(tmp_path):
    """One worker slot: the next queued scan may only start after the thread ends."""
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(30.0, 0.0), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(
            timeout_seconds=1,
            deadline_grace_seconds=0.5,
            max_concurrent=1,
            max_queued=2,
        ),
        multi_repo=True,
    )
    with TestClient(app) as client:
        first = submit_scan(client, url=REPO_A)
        wait_status(client, first["task_id"], {"SCANNING"})
        second = submit_scan(client, url=REPO_B)

        failed = wait_status(client, first["task_id"], {"FAILED"}, timeout=8.0)
        assert failed["error_code"] == "SCAN_TIMEOUT"
        # The logical state is terminal, but the physical capacity is still held.
        assert get_task(client, second["task_id"])["status"] == "QUEUED"
        time.sleep(0.2)
        assert get_task(client, second["task_id"])["status"] == "QUEUED"

        scanner.stop_requested.set()
        wait_until(lambda: scanner.exited.is_set(), message="scanner thread never returned")

        completed = wait_terminal(client, second["task_id"], timeout=15.0)
        assert completed["status"] == "COMPLETED", completed
        assert completed["report_id"] is not None

    assert work_leftovers(settings) == []


def test_next_scan_runs_while_a_timed_out_thread_is_still_running(tmp_path):
    """A second worker keeps serving work; the leaked slot is not double counted."""
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(30.0, 0.0), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(
            timeout_seconds=1,
            deadline_grace_seconds=0.5,
            max_concurrent=2,
            max_queued=2,
        ),
        multi_repo=True,
    )
    with TestClient(app) as client:
        slow = submit_scan(client, url=REPO_A)
        wait_status(client, slow["task_id"], {"SCANNING"})
        fast = submit_scan(client, url=REPO_B)

        completed = wait_terminal(client, fast["task_id"], timeout=15.0)
        assert completed["status"] == "COMPLETED", completed
        # The slow scan was still running its thread when the other one finished.
        assert scanner.calls == 2
        assert scanner.completions == 1
        assert get_task(client, slow["task_id"])["status"] in {"SCANNING", "FAILED"}

        failed = wait_status(client, slow["task_id"], {"FAILED"}, timeout=8.0)
        assert failed["error_code"] == "SCAN_TIMEOUT"

        scanner.stop_requested.set()
        wait_until(lambda: _snapshot_dirs(settings) == [], message="snapshot was never released")

    assert work_leftovers(settings) == []


def test_snapshot_is_released_only_after_the_thread_ends(tmp_path):
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(30.0,), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(timeout_seconds=1, deadline_grace_seconds=0.5),
    )
    with TestClient(app) as client:
        releases: list[Path] = []
        snapshots = components_of(client).snapshots
        original_release = snapshots.release

        def recording_release(snapshot):
            releases.append(Path(settings.work_dir) / snapshot.snapshot_ref)
            original_release(snapshot)

        snapshots.release = recording_release  # type: ignore[method-assign]

        accepted = submit_scan(client)
        wait_status(client, accepted["task_id"], {"SCANNING"})
        failed = wait_status(client, accepted["task_id"], {"FAILED"}, timeout=8.0)
        assert failed["error_code"] == "SCAN_TIMEOUT"

        # 1. No release while the thread is still reading the workspace.
        assert releases == []
        assert len(_snapshot_dirs(settings)) == 1

        scanner.stop_requested.set()
        wait_until(lambda: scanner.exited.is_set(), message="scanner thread never returned")

        # 2. Released exactly once, and only after the thread returned.
        wait_until(lambda: _snapshot_dirs(settings) == [], message="snapshot was never released")
        assert len(releases) == 1, "the snapshot must be released exactly once"
        time.sleep(0.2)
        assert len(releases) == 1, "the snapshot must be released exactly once"

    assert work_leftovers(settings) == []


def test_completion_before_the_deadline_still_produces_a_report(tmp_path):
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(0.2,), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(timeout_seconds=3, deadline_grace_seconds=1.0),
    )
    with TestClient(app) as client:
        accepted = submit_scan(client)
        task = wait_terminal(client, accepted["task_id"])

    assert task["status"] == "COMPLETED", task
    assert task["report_id"] is not None
    assert task["error_code"] is None


def test_deadline_and_cancellation_race_leaves_one_terminal_state(tmp_path):
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(30.0,), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(timeout_seconds=1, deadline_grace_seconds=0.5),
    )
    with TestClient(app) as client:
        accepted = submit_scan(client)
        task_id = accepted["task_id"]
        wait_status(client, task_id, {"SCANNING"})

        # Land the cancel inside the deadline/grace window.
        time.sleep(1.2)
        response = client.post(f"/api/v1/scans/{task_id}/cancel")
        assert response.status_code in {202, 409}, response.text

        task = wait_terminal(client, task_id, timeout=8.0)
        observed = task["status"]
        assert observed in {"CANCELLED", "FAILED"}, task
        assert task["report_id"] is None

        # Exactly one terminal state: it never changes afterwards.
        for _ in range(10):
            time.sleep(0.05)
            current = get_task(client, task_id)
            assert current["status"] == observed, current

        scanner.stop_requested.set()
        wait_until(lambda: scanner.exited.is_set(), message="scanner thread never returned")

    assert work_leftovers(settings) == []


def test_timed_out_task_never_gains_a_success_report(tmp_path):
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(30.0,), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(timeout_seconds=1, deadline_grace_seconds=0.5),
    )
    with TestClient(app) as client:
        accepted = submit_scan(client)
        task = wait_status(client, accepted["task_id"], {"FAILED"}, timeout=8.0)
        assert task["report_id"] is None

    database_path = settings.database_url.removeprefix("sqlite:///")
    with sqlite3.connect(database_path) as connection:
        reports = connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
    assert reports == 0, "a timed out task must not persist a report"


def test_consecutive_timeouts_keep_the_worker_usable(tmp_path):
    """Three scans time out in a row; the pool still serves the fourth."""
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(1.0, 1.0, 1.0, 0.0), cooperative=False)
    app = build_app(
        settings,
        scanners=[scanner],
        runtime_limits=limits(
            timeout_seconds=0.4,
            deadline_grace_seconds=0.3,
            max_concurrent=1,
            max_queued=2,
        ),
        multi_repo=True,
    )
    with TestClient(app) as client:
        for url in (REPO_A, REPO_B, REPO_C):
            accepted = submit_scan(client, url=url)
            task = wait_status(client, accepted["task_id"], {"FAILED"}, timeout=10.0)
            assert task["error_code"] == "SCAN_TIMEOUT", task
            wait_until(
                lambda: _snapshot_dirs(settings) == [],
                message="snapshot was not released after the thread returned",
            )

        fast = submit_scan(client, url=REPO_D)
        completed = wait_terminal(client, fast["task_id"], timeout=15.0)
        assert completed["status"] == "COMPLETED", completed

    assert work_leftovers(settings) == []


def test_shutdown_while_a_timed_out_thread_runs_leaves_no_zombie(tmp_path):
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delays=(30.0,), cooperative=False)
    runtime_limits = limits(timeout_seconds=0.5, deadline_grace_seconds=0.3)

    with TestClient(
        build_app(settings, scanners=[scanner], runtime_limits=runtime_limits)
    ) as client:
        accepted = submit_scan(client)
        task_id = accepted["task_id"]
        wait_status(client, task_id, {"SCANNING"})
    # Leaving the context stopped the app while the scanner thread was running.

    scanner.stop_requested.set()
    wait_until(lambda: scanner.exited.is_set(), message="scanner thread never returned")
    wait_until(
        lambda: _snapshot_dirs(settings) == [],
        message="the deferred snapshot release never ran",
    )

    with TestClient(
        build_app(settings, scanners=[scanner], runtime_limits=runtime_limits)
    ) as client:
        recovered = get_task(client, task_id)
        assert recovered["status"] in {"FAILED", "CANCELLED"}, recovered
        assert recovered["report_id"] is None
        assert recovered["error_code"] != "SCAN_INTERRUPTED", (
            "the pipeline must have written a terminal state itself"
        )

    assert work_leftovers(settings) == []
