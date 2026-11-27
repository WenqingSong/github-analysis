"""Optional live smoke test against one small public GitHub repository.

Disabled by default: the standard suite must never touch the network. Run with
``REPOLENS_LIVE_GITHUB=1 docker compose run --rm api pytest \\
tests/integration/providers/test_github_live_smoke.py -q``.

The test only fetches metadata, one commit and the ZIP archive; it never
executes repository code or installs dependencies.
"""

from __future__ import annotations

import os

import pytest

from app.core.config import Settings
from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.storage.snapshot import SnapshotManager

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(
        os.environ.get("REPOLENS_LIVE_GITHUB") != "1",
        reason="live GitHub access disabled (set REPOLENS_LIVE_GITHUB=1 to enable)",
    ),
]

LIVE_URL = "https://github.com/octocat/Hello-World"


async def test_live_public_repository_snapshot(tmp_path) -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        work_dir=tmp_path / "work",
        database_url=f"sqlite:///{tmp_path / 'repolens.db'}",
    )
    manager = SnapshotManager(settings)
    provider = GitHubProvider(settings, snapshots=manager)
    try:
        ref = provider.validate_url(LIVE_URL)
        metadata = await provider.get_metadata(ref)
        assert metadata.is_private is False
        assert metadata.provider_repository_id > 0

        commit = await provider.resolve_commit(ref, metadata.default_branch)
        assert len(commit.sha) == 40

        snapshot = await provider.fetch_snapshot(ref, commit.sha)
        try:
            inventory = manager.inventory_for(snapshot)
            assert inventory.total_files > 0
            assert snapshot.root_prefix
            reader = manager.reader_for(snapshot)
            first_text = next(entry.path for entry in inventory.files if entry.eligible)
            assert isinstance(reader.read_text(first_text), str)
        finally:
            manager.release(snapshot)
    finally:
        await provider.aclose()
