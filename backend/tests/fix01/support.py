"""Harness for the BE-FIX-01 regression suite.

Only the network layer is replaced: the application graph is the production one
built by ``app.composition.build_components`` (real SQLite stores, real snapshot
manager, real aggregator/score engine). Two seams are rewired, exactly like the
BE-09 assembly harness does:

* the registered *scanners*, so a scan can be made to ignore its deadline;
* the runtime ``ScanLimits``, so timeouts can be observed in seconds.

This module is self-contained on purpose: the suite must keep working without
depending on another agent's test helpers.
"""

from __future__ import annotations

import threading
import time
import zlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.application.orchestration.assembly import build_scan_stack
from app.application.orchestration.runtime import ScanLimits
from app.composition import AppComponents, build_components
from app.core.config import Settings
from app.domain.enums import EngineStatus, RepositoryProviderName, RiskCategory, ScannerStatus
from app.domain.models.repository import CommitInfo, RepositoryMetadata, RepositoryRef
from app.domain.models.scanning import CoverageContribution, ScannerResult
from app.domain.ports.scanner import Scanner
from app.infrastructure.providers.url import parse_github_url
from app.main import create_app
from tests.integration.assembly.support import (
    FIXTURE_FETCHED_AT,
    FixtureRepositoryProvider,
    make_commit,
    make_settings,
    provider_builder_for,
)

API = "/api/v1"

#: Small repository with a README, a manifest and an entry point.
FILES: dict[str, str] = {
    "README.md": (
        "# Fix Suite\n\n## Installation\n\npip install -r requirements.txt\n\n"
        "## Usage\n\npython app.py\n"
    ),
    "requirements.txt": "requests==2.32.0\n",
    "app.py": "print('fix-suite')\n",
}

REPO_A = "https://github.com/fix-org/repo-a"
REPO_B = "https://github.com/fix-org/repo-b"
REPO_C = "https://github.com/fix-org/repo-c"
REPO_D = "https://github.com/fix-org/repo-d"

TERMINAL = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED"}


# ---------------------------------------------------------------------------
# Scanners
# ---------------------------------------------------------------------------
class ScriptedScanner:
    """Scanner with a controlled duration that can ignore its cancellation token.

    ``delays`` is the duration of the 1st, 2nd, … invocation; the last value
    repeats. ``cooperative=False`` never polls ``context.check_budget()``, which
    is exactly the scanner BE-AUD-001 could not bound.
    """

    category = RiskCategory.COMPLETENESS
    version = "1.0.0"

    def __init__(
        self,
        *,
        delays: Sequence[float] = (0.0,),
        cooperative: bool = True,
        scanner_id: str = "scripted",
    ) -> None:
        self.scanner_id = scanner_id
        self._delays = tuple(delays)
        self._cooperative = cooperative
        self._lock = threading.Lock()
        self.calls = 0
        self.completions = 0
        #: Set as soon as a `scan()` call starts.
        self.started = threading.Event()
        #: Set when a `scan()` call leaves (either result or budget error).
        self.exited = threading.Event()
        #: Test-controlled release valve so a "runaway" scan can be stopped.
        self.stop_requested = threading.Event()

    def scan(self, context) -> ScannerResult:
        with self._lock:
            index = self.calls
            self.calls += 1
        delay = self._delays[min(index, len(self._delays) - 1)]
        self.started.set()
        try:
            end = time.monotonic() + delay
            while time.monotonic() < end:
                if self.stop_requested.is_set():
                    break
                if self._cooperative:
                    context.check_budget()
                time.sleep(0.02)
            with self._lock:
                self.completions += 1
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
        finally:
            self.exited.set()


# ---------------------------------------------------------------------------
# Provider (several repositories, per-repository call counter)
# ---------------------------------------------------------------------------
class MultiRepositoryProvider:
    """Offline provider that serves each GitHub URL as its own repository."""

    provider = RepositoryProviderName.GITHUB

    def __init__(self, snapshots, *, files: Mapping[str, str]) -> None:
        self._snapshots = snapshots
        self._files = dict(files)
        self._inner: dict[str, FixtureRepositoryProvider] = {}
        self.calls: list[str] = []

    def _provider_for(self, ref: RepositoryRef) -> FixtureRepositoryProvider:
        existing = self._inner.get(ref.full_name)
        if existing is not None:
            return existing
        provider_id = 900_000 + (zlib.crc32(ref.full_name.encode()) % 90_000)
        metadata = RepositoryMetadata(
            provider=RepositoryProviderName.GITHUB,
            provider_repository_id=provider_id,
            owner=ref.owner,
            name=ref.name,
            full_name=ref.full_name,
            default_branch="main",
            description=f"fix fixture for {ref.full_name}",
            is_private=False,
            is_archived=False,
            is_fork=False,
            primary_language="Python",
            license_spdx_id="MIT",
            stars=0,
            size_kb=1,
            html_url=ref.canonical_url,
            fetched_at=FIXTURE_FETCHED_AT,
        )
        provider = FixtureRepositoryProvider(
            self._snapshots,
            files=self._files,
            ref=ref,
            metadata=metadata,
            commit=make_commit(),
        )
        self._inner[ref.full_name] = provider
        return provider

    # --- RepositoryProvider port -----------------------------------------
    def validate_url(self, url: str) -> RepositoryRef:
        self.calls.append("validate_url")
        return parse_github_url(url)

    async def get_metadata(self, ref: RepositoryRef) -> RepositoryMetadata:
        self.calls.append("get_metadata")
        return await self._provider_for(ref).get_metadata(ref)

    async def resolve_commit(self, ref: RepositoryRef, branch: str | None) -> CommitInfo:
        self.calls.append("resolve_commit")
        return await self._provider_for(ref).resolve_commit(ref, branch)

    async def fetch_snapshot(self, ref: RepositoryRef, sha: str) -> object:
        self.calls.append("fetch_snapshot")
        return await self._provider_for(ref).fetch_snapshot(ref, sha)


def _multi_repo_builder(files: Mapping[str, str]):
    def _build(settings: Settings, snapshots, clock):
        del settings, clock
        return MultiRepositoryProvider(snapshots, files=files)

    return _build


# ---------------------------------------------------------------------------
# Application assembly
# ---------------------------------------------------------------------------
def limits(
    *,
    timeout_seconds: int = 30,
    deadline_grace_seconds: float = 0.5,
    **overrides: Any,
) -> ScanLimits:
    values: dict[str, Any] = {
        "timeout_seconds": timeout_seconds,
        "max_concurrent": 2,
        "max_queued": 4,
        "heartbeat_seconds": 15.0,
        "shutdown_grace_seconds": 1.0,
        "abandon_grace_seconds": 1.0,
        "deadline_grace_seconds": deadline_grace_seconds,
    }
    values.update(overrides)
    return ScanLimits(**values)


def build_app(
    settings: Settings,
    *,
    scanners: Sequence[Scanner],
    runtime_limits: ScanLimits | None = None,
    multi_repo: bool = False,
    files: Mapping[str, str] | None = None,
) -> FastAPI:
    """Assemble the production graph with the given scanners/limits."""
    file_set = files or FILES
    builder = _multi_repo_builder(file_set) if multi_repo else provider_builder_for(file_set)
    resolved_limits = runtime_limits or limits()

    async def factory(settings: Settings) -> AppComponents:
        components = await build_components(settings, provider_builder=builder)
        stack = build_scan_stack(
            settings=settings,
            clock=components.clock,
            provider=components.provider,
            snapshot_access=components.snapshots,
            inventory_loader=components.snapshots.inventory_for,
            technology_detector=components.technology_detector,
            scanners=list(scanners),
            aggregator=components.aggregator,
            score_engine=components.score_engine,
            repository_store=components.stores.repositories,
            task_store=components.stores.scan_tasks,
            report_store=components.stores.reports,
            finding_store=components.stores.findings,
            report_cache=components.report_cache,
            ai_advice_store=components.stores.ai_advice,
            ai_advisor=components.ai_advisor,
            exporters=components.exporters,
            mark_repository_scanned=components.stores.repositories.mark_scanned,
            limits=resolved_limits,
            policy=components.policy,
            rule_config=components.rule_config,
        )
        return replace(components, stack=stack, scanners=tuple(scanners))

    return create_app(settings, components_factory=factory)


# ---------------------------------------------------------------------------
# HTTP helpers (bounded polling, no fixed sleeps)
# ---------------------------------------------------------------------------
def submit_scan(
    client: TestClient,
    *,
    url: str = "https://github.com/repolens-fixtures/demo-service",
    force_rescan: bool = False,
) -> dict:
    response = client.post(
        f"{API}/scans",
        json={"repository_url": url, "force_rescan": force_rescan},
    )
    assert response.status_code == 202, response.text
    payload = response.json()
    assert payload["code"] == "OK"
    return payload["data"]


def get_task(client: TestClient, task_id: str) -> dict:
    response = client.get(f"{API}/scans/{task_id}")
    assert response.status_code == 200, response.text
    return response.json()["data"]


def wait_status(
    client: TestClient,
    task_id: str,
    statuses: Iterable[str],
    *,
    timeout: float = 15.0,
) -> dict:
    wanted = set(statuses)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        task = get_task(client, task_id)
        if task["status"] in wanted:
            return task
        time.sleep(0.02)
    raise AssertionError(f"task {task_id} never reached {wanted}: {get_task(client, task_id)}")


def wait_terminal(client: TestClient, task_id: str, *, timeout: float = 20.0) -> dict:
    return wait_status(client, task_id, TERMINAL, timeout=timeout)


def wait_until(predicate: Callable[[], bool], *, timeout: float = 10.0, message: str = "") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError(message or "condition was not met in time")


def work_leftovers(settings: Settings) -> list[str]:
    """Snapshot/tmp/staging directories still on disk."""
    leftovers: list[str] = []
    for name in ("snapshots", "tmp"):
        base = Path(settings.work_dir) / name
        if base.is_dir():
            leftovers.extend(str(child) for child in base.iterdir())
    leftovers.extend(str(child) for child in Path(settings.work_dir).glob("repolens-gitleaks-*"))
    return leftovers


__all__ = [
    "API",
    "FILES",
    "REPO_A",
    "REPO_B",
    "REPO_C",
    "REPO_D",
    "MultiRepositoryProvider",
    "ScriptedScanner",
    "build_app",
    "get_task",
    "limits",
    "make_settings",
    "submit_scan",
    "wait_status",
    "wait_terminal",
    "wait_until",
    "work_leftovers",
]
