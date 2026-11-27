"""A06 — task execution, cancellation, timeout and resource lifecycle.

Uses the real orchestrator/pipeline/executor/EventBus with a scripted scanner so
that timing is observable, plus the real fixture provider for merge/queue paths.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app.application.orchestration.state_machine import apply_update
from app.core.config import Settings
from app.domain.enums import EngineStatus, RiskCategory, ScannerStatus, ScanStatus
from app.domain.models.scanning import CoverageContribution, ScannerResult
from app.infrastructure.persistence.errors import IllegalTaskTransitionError
from app.main import create_app
from tests.audit.support import components_factory, fast_limits
from tests.factories.builders import make_scan_task
from tests.fix01.support import wait_until
from tests.integration.assembly.support import (
    HARDCODED_PATH_REPO,
    NORMAL_REPO,
    components_of,
    get_task,
    make_metadata,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)

API = "/api/v1"
FILES = {
    "README.md": (
        "# Audit\n\n## Installation\n\npip install -r requirements.txt\n\n## Usage\n\npython app.py\n"
    ),
    "requirements.txt": "requests==2.32.0\n",
    "app.py": "print('audit')\n",
}


class ScriptedScanner:
    """Scanner with a controlled duration; can ignore its cancellation token."""

    category = RiskCategory.COMPLETENESS
    version = "1.0.0"

    def __init__(self, *, delay: float, cooperative: bool = True, scanner_id: str = "scripted"):
        self.scanner_id = scanner_id
        self._delay = delay
        self._cooperative = cooperative
        self.finished = 0

    def scan(self, context) -> ScannerResult:
        end = time.monotonic() + self._delay
        while time.monotonic() < end:
            if self._cooperative:
                context.check_budget()
            time.sleep(0.02)
        self.finished += 1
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


REPO_A = "https://github.com/audit-org/repo-a"
REPO_B = "https://github.com/audit-org/repo-b"
REPO_C = "https://github.com/audit-org/repo-c"


def _app(settings: Settings, *, scanners, limits, multi_repo: bool = False):
    return create_app(
        settings,
        components_factory=components_factory(
            files=FILES, scanners=scanners, limits=limits, multi_repo=multi_repo
        ),
    )


def _wait_status(
    client: TestClient, task_id: str, statuses: set[str], timeout: float = 15.0
) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        task = get_task(client, task_id)
        if task["status"] in statuses:
            return task
        time.sleep(0.02)
    raise AssertionError(f"task {task_id} never reached {statuses}: {get_task(client, task_id)}")


def _work_is_empty(settings: Settings) -> list[str]:
    leftovers: list[str] = []
    for name in ("snapshots", "tmp"):
        base = Path(settings.work_dir) / name
        if base.is_dir():
            leftovers.extend(str(child) for child in base.iterdir())
    leftovers.extend(str(child) for child in Path(settings.work_dir).glob("repolens-gitleaks-*"))
    return leftovers


def _db_path(settings: Settings) -> str:
    return settings.database_url.removeprefix("sqlite:///")


# ---------------------------------------------------------------------------
# Admission, merging, queue bounds
# ---------------------------------------------------------------------------
def test_identical_submissions_merge_into_a_single_scan(tmp_path):
    settings = make_settings(tmp_path)
    app = _app(
        settings,
        scanners=[ScriptedScanner(delay=2.0)],
        limits=fast_limits(max_concurrent=1, max_queued=2, shutdown_grace_seconds=3.0),
    )
    with TestClient(app) as client:
        first = submit_scan(client)
        _wait_status(client, first["task_id"], {"SCANNING"})
        second = submit_scan(client)
        third = submit_scan(client, force_rescan=True)
        assert second["task_id"] == first["task_id"]
        assert third["task_id"] == first["task_id"]
        assert wait_for_terminal(client, first["task_id"], timeout=20)["status"] == "COMPLETED"
        with sqlite3.connect(_db_path(settings)) as connection:
            assert connection.execute("SELECT COUNT(*) FROM scan_tasks").fetchone()[0] == 1
            assert connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1


def test_queue_full_is_rejected_without_creating_a_task(tmp_path):
    settings = make_settings(tmp_path)
    app = _app(
        settings,
        scanners=[ScriptedScanner(delay=2.0)],
        limits=fast_limits(max_concurrent=1, max_queued=1, shutdown_grace_seconds=3.0),
        multi_repo=True,
    )
    with TestClient(app) as client:
        first = submit_scan(client, url=REPO_A)
        _wait_status(client, first["task_id"], {"SCANNING"})
        queued = submit_scan(client, url=REPO_B)
        rejected = client.post(f"{API}/scans", json={"repository_url": REPO_C})
        assert rejected.status_code == 429, rejected.text
        assert rejected.json()["code"] == "SCAN_QUEUE_FULL"
        # The rejected submission created no task row.
        with sqlite3.connect(_db_path(settings)) as connection:
            assert connection.execute("SELECT COUNT(*) FROM scan_tasks").fetchone()[0] == 2
        assert wait_for_terminal(client, queued["task_id"], timeout=20)["status"] == "COMPLETED"


# ---------------------------------------------------------------------------
# Cancellation
# ---------------------------------------------------------------------------
def test_cancel_queued_task_reaches_cancelled(tmp_path):
    settings = make_settings(tmp_path)
    app = _app(
        settings,
        scanners=[ScriptedScanner(delay=2.0)],
        limits=fast_limits(max_concurrent=1, max_queued=2, shutdown_grace_seconds=3.0),
        multi_repo=True,
    )
    with TestClient(app) as client:
        first = submit_scan(client, url=REPO_A)
        _wait_status(client, first["task_id"], {"SCANNING"})
        queued = submit_scan(client, url=REPO_B)
        response = client.post(f"{API}/scans/{queued['task_id']}/cancel")
        assert response.status_code == 202, response.text
        cancelled = _wait_status(client, queued["task_id"], {"CANCELLED"})
        assert cancelled["finished_at"] is not None
        assert cancelled["report_id"] is None
        assert wait_for_terminal(client, first["task_id"], timeout=20)["status"] == "COMPLETED"


def test_cancel_running_task_stops_work_and_releases_resources(tmp_path):
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delay=10.0)
    app = _app(
        settings,
        scanners=[scanner],
        limits=fast_limits(max_concurrent=1, shutdown_grace_seconds=2.0),
    )
    with TestClient(app) as client:
        accepted = submit_scan(client)
        _wait_status(client, accepted["task_id"], {"SCANNING"})
        response = client.post(f"{API}/scans/{accepted['task_id']}/cancel")
        assert response.status_code == 202
        task = _wait_status(client, accepted["task_id"], {"CANCELLED"}, timeout=10)
        assert task["report_id"] is None
        wait_until(
            lambda: not _work_is_empty(settings), timeout=2.0, message="snapshot not released"
        )
        assert scanner.finished == 0  # the thread observed the token
        second = submit_scan(client)
        assert wait_for_terminal(client, second["task_id"], timeout=20)["status"] == "COMPLETED"


# ---------------------------------------------------------------------------
# Deadline
# ---------------------------------------------------------------------------
def test_cooperative_deadline_yields_scan_timeout(tmp_path):
    settings = make_settings(tmp_path)
    app = _app(
        settings,
        scanners=[ScriptedScanner(delay=10.0)],
        limits=fast_limits(timeout_seconds=1),
    )
    with TestClient(app) as client:
        accepted = submit_scan(client)
        task = _wait_status(client, accepted["task_id"], {"FAILED"}, timeout=10)
        assert task["error_code"] == "SCAN_TIMEOUT"
        assert task["report_id"] is None
        wait_until(
            lambda: not _work_is_empty(settings), timeout=2.0, message="snapshot not released"
        )
        # The worker slot was released: a second scan starts and times out too.
        second = submit_scan(client)
        again = _wait_status(client, second["task_id"], {"FAILED"}, timeout=10)
        assert again["error_code"] == "SCAN_TIMEOUT"


def test_deadline_is_not_enforced_while_a_scanner_ignores_it(tmp_path):
    """The scan deadline is cooperative only: no watchdog ends the task.

    CONTRACTS §6.4 defines ``SCAN_TIMEOUT`` as the task level outcome of
    ``SCAN_TIMEOUT_SECONDS``. With a scanner that does not poll
    ``check_budget()`` the task stays ``SCANNING`` for the whole scanner
    duration (4 s observed with ``timeout_seconds=1``): neither the terminal
    state nor the worker slot is released at the deadline.
    """
    settings = make_settings(tmp_path)
    scanner = ScriptedScanner(delay=4.0, cooperative=False)
    app = _app(settings, scanners=[scanner], limits=fast_limits(timeout_seconds=1))
    with TestClient(app) as client:
        accepted = submit_scan(client)
        _wait_status(client, accepted["task_id"], {"SCANNING"})
        deadline = time.monotonic() + 1.0 + 1.5  # timeout + grace
        while time.monotonic() < deadline:
            time.sleep(0.05)
        task = get_task(client, accepted["task_id"])
        assert task["status"] == "FAILED", task
        # Drain the runaway scanner so shutdown is clean (not an assertion).
        _wait_status(client, accepted["task_id"], {"FAILED", "COMPLETED"}, timeout=15)


# ---------------------------------------------------------------------------
# Shutdown and restart
# ---------------------------------------------------------------------------
def test_shutdown_with_an_inflight_scan_writes_a_terminal_state(tmp_path):
    settings = make_settings(tmp_path)
    app = _app(
        settings,
        scanners=[ScriptedScanner(delay=10.0)],
        limits=fast_limits(shutdown_grace_seconds=2.0),
    )
    with TestClient(app) as client:
        accepted = submit_scan(client)
        task_id = accepted["task_id"]
        _wait_status(client, task_id, {"SCANNING"})
    with running_app(settings, files=NORMAL_REPO) as client:
        task = get_task(client, task_id)
    assert task["status"] in {"CANCELLED", "FAILED"}, task
    assert task["finished_at"] is not None
    assert task["report_id"] is None
    assert _work_is_empty(settings) == []


def test_restart_marks_leftover_active_tasks_as_interrupted(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        task, _ = scan_once(client)
        stores = components_of(client).stores
        leftover = stores.scan_tasks.create(
            make_scan_task(
                repository_id=UUID(task["repository_id"]),
                status=ScanStatus.SCANNING,
            )
        )
    assert leftover.status is ScanStatus.SCANNING

    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        recovered = get_task(client, str(leftover.id))
    assert recovered["status"] == "FAILED"
    assert recovered["error_code"] == "SCAN_INTERRUPTED"
    assert recovered["report_id"] is None


def test_terminal_task_is_immutable_in_the_store(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        task, _ = scan_once(client)
        stores = components_of(client).stores
        stored = stores.scan_tasks.get(UUID(task["id"]))
        attempted = stored.model_copy(update={"progress": 50})
        with pytest.raises(IllegalTaskTransitionError):
            stores.scan_tasks.update(attempted)


def test_running_task_cannot_move_back_to_an_earlier_stage(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        stores = components_of(client).stores
        repository = stores.repositories.upsert(make_metadata())
        task = stores.scan_tasks.create(
            make_scan_task(repository_id=repository.id, status=ScanStatus.SCANNING)
        )
        back = apply_update(task, status=ScanStatus.FETCHING, progress=30)
        with pytest.raises(IllegalTaskTransitionError):
            stores.scan_tasks.update(back)
