"""Local fixtures for BE-02 tests (the shared ``conftest.py`` is owned by BE-01)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from pathlib import Path

import httpx
import pytest
import respx

from app.core.config import Settings
from app.domain.models.scanning import ScanPolicy
from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.storage.policy import scan_policy_from_settings
from app.infrastructure.storage.snapshot import SnapshotManager
from tests.fixtures.github.payloads import (
    COMMIT_SHA,
    commit_by_sha_route_url,
    commit_payload,
)


@pytest.fixture()
def settings_factory(tmp_path: Path) -> Callable[..., Settings]:
    """Build an isolated :class:`Settings` (own WORK_DIR, never the real one)."""

    def factory(**overrides: object) -> Settings:
        values: dict[str, object] = {
            "_env_file": None,
            "app_env": "test",
            "log_level": "WARNING",
            "database_url": f"sqlite:///{tmp_path / 'repolens-test.db'}",
            "work_dir": tmp_path / "work",
            "evidence_hmac_key": "test-only-hmac-key",
        }
        values.update(overrides)
        return Settings(**values)  # type: ignore[arg-type]

    return factory


@pytest.fixture()
def manager(settings: Settings) -> SnapshotManager:
    return SnapshotManager(settings)


@pytest.fixture()
def policy(settings: Settings) -> ScanPolicy:
    return scan_policy_from_settings(settings)


@pytest.fixture()
async def provider(settings: Settings) -> AsyncIterator[GitHubProvider]:
    instance = GitHubProvider(settings)
    try:
        yield instance
    finally:
        await instance.aclose()


@pytest.fixture()
def commit_lookup() -> Callable[[], respx.Route]:
    """Mock the single-commit lookup used when a bare SHA is fetched."""

    def install(sha: str = COMMIT_SHA) -> respx.Route:
        return respx.get(commit_by_sha_route_url(sha)).mock(
            return_value=httpx.Response(200, json=commit_payload(sha=sha))
        )

    return install
