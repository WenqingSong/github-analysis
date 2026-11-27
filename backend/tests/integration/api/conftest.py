"""Local FastAPI app for the BE-07 route tests.

``app/main.py`` and ``app/api/router.py`` are off-limits, so the tests build the
production app factory and mount the BE-07 routers on that local instance. The
lifespan is wrapped to start/stop the scan stack exactly the way BE-09 will.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.router import API_PREFIX
from app.application.orchestration.runtime import ScanLimits
from app.core.config import Settings
from app.domain.enums import ExportFormat
from app.main import create_app
from tests.unit.orchestration.support import (
    FakeAIAdvisor,
    FakeBundle,
    FakeSnapshotAccess,
    GatedScanner,
    StubExporter,
    build_bundle,
    make_scanner_results,
)


@pytest.fixture()
def api_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        app_env="test",
        log_level="WARNING",
        database_url=f"sqlite:///{tmp_path / 'api.db'}",
        work_dir=tmp_path / "work",
        ai_mode="mock",
        evidence_hmac_key="test-only-hmac-key",
        scan_max_concurrent=2,
        scan_max_queued=4,
    )


@pytest.fixture()
def gate() -> threading.Event:
    return threading.Event()


@pytest.fixture()
def entered() -> threading.Event:
    return threading.Event()


@pytest.fixture()
def exporters() -> tuple:
    return (
        StubExporter(ExportFormat.json, media_type="application/json", prefix='{"report"'),
        StubExporter(ExportFormat.markdown, media_type="text/markdown; charset=utf-8", prefix="#"),
    )


@pytest.fixture()
def bundle(api_settings: Settings, gate, entered, exporters) -> FakeBundle:
    scanners = [
        GatedScanner(result, gate=gate, on_enter=entered.set)
        for result in make_scanner_results().values()
    ]
    return build_bundle(
        settings=api_settings,
        scanners=scanners,
        snapshot_access=FakeSnapshotAccess(),
        advisor=FakeAIAdvisor(),
        exporters=exporters,
        limits=ScanLimits(
            timeout_seconds=30,
            max_concurrent=2,
            max_queued=4,
            heartbeat_seconds=0.05,
            shutdown_grace_seconds=1.0,
            abandon_grace_seconds=2.0,
        ),
    )


def build_app(bundle: FakeBundle, settings: Settings) -> FastAPI:
    """Swap the wired scan stack of the real factory for the fake bundle.

    Since BE-09 the factory registers the ``scans``/``reports`` routers itself
    (``app/api/router.py``), so mounting them here again would duplicate every
    path and operation id in OpenAPI. The fake bundle is injected instead, and
    the local lifespan drives its start/stop.
    """
    app = create_app(settings)
    assert any(
        getattr(route, "path", "").startswith(f"{API_PREFIX}/scans") for route in app.routes
    ), "the factory must register the scan routes"
    app.state.scan_stack = bundle.stack

    base_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(app_: FastAPI):
        async with base_lifespan(app_) as state:
            await bundle.stack.start()
            try:
                yield state
            finally:
                await bundle.stack.stop()

    app.router.lifespan_context = lifespan
    return app


@pytest.fixture()
def api_app(bundle: FakeBundle, api_settings: Settings) -> FastAPI:
    return build_app(bundle, api_settings)


@pytest.fixture()
def client(api_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(api_app) as test_client:
        yield test_client


# ---------------------------------------------------------------------------
# Sync helpers (bounded polling, no fixed sleeps for synchronisation)
# ---------------------------------------------------------------------------
TERMINAL_STATUSES = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED"}


def wait_until(predicate, *, timeout: float = 10.0, interval: float = 0.005) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("condition was not met in time")


def get_task(client: TestClient, task_id: str) -> dict:
    response = client.get(f"/api/v1/scans/{task_id}")
    assert response.status_code == 200, response.text
    return response.json()["data"]


def wait_for_terminal(client: TestClient, task_id: str, *, timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        task = get_task(client, task_id)
        if task["status"] in TERMINAL_STATUSES:
            return task
        time.sleep(0.01)
    raise AssertionError(f"task {task_id} did not reach a terminal state")


def submit_scan(client: TestClient, url: str = "https://github.com/acme/demo-service", **extra):
    response = client.post("/api/v1/scans", json={"repository_url": url, **extra})
    assert response.status_code == 202, response.text
    return response.json()["data"]


def completed_scan(client: TestClient, gate: threading.Event) -> dict:
    """Submit a scan, release the scanner gate, and return the terminal task."""
    gate.set()
    accepted = submit_scan(client)
    return wait_for_terminal(client, accepted["task_id"])


__all__ = [
    "TERMINAL_STATUSES",
    "build_app",
    "completed_scan",
    "get_task",
    "submit_scan",
    "wait_for_terminal",
    "wait_until",
]
