"""End-to-end wiring: URL -> ref -> metadata -> commit -> ZIP -> inventory -> reader."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.infrastructure.providers.github import GitHubProvider
from tests.fixtures.github.archives import DEFAULT_ROOT, build_zip, raw_zip
from tests.fixtures.github.payloads import (
    COMMIT_SHA,
    archive_route_url,
    commits_payload,
    commits_route_url,
    metadata_route_url,
    repo_payload,
)
from tests.fixtures.github.snapshots import snapshot_paths


@respx.mock
async def test_repository_snapshot_pipeline(settings: Settings) -> None:
    metadata_route = respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(200, json=repo_payload())
    )
    commits_route = respx.get(commits_route_url()).mock(
        return_value=httpx.Response(200, json=commits_payload())
    )
    archive_route = respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200,
            content=build_zip(
                {
                    "README.md": "# Demo service\n",
                    "requirements.txt": "fastapi==0.115.0\n",
                    "app/main.py": "print('hello')\n",
                    ".env": "APP_ENV=development\n",
                    "assets/logo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 16,
                }
            ),
            headers={"content-type": "application/zip"},
        )
    )

    provider = GitHubProvider(settings)
    try:
        ref = provider.validate_url("https://github.com/Acme/Demo-Service.git/")
        assert ref.full_name == "acme/demo-service"

        metadata = await provider.get_metadata(ref)
        assert metadata.default_branch == "main"

        commit = await provider.resolve_commit(ref, metadata.default_branch)
        assert commit.sha == COMMIT_SHA

        snapshot = await provider.fetch_snapshot(ref, commit.sha)
        try:
            # The download is pinned to the resolved commit, not to the branch.
            assert str(archive_route.calls.last.request.url).endswith(f"/zip/{COMMIT_SHA}")
            assert "main" not in str(archive_route.calls.last.request.url)
            assert snapshot.commit.sha == COMMIT_SHA
            assert snapshot.root_prefix == f"{DEFAULT_ROOT}/"
            assert snapshot.file_count == 5

            manager = provider.snapshot_manager
            inventory = manager.inventory_for(snapshot)
            assert inventory.total_files == 5
            assert inventory.total_files == inventory.eligible_files + inventory.excluded_files
            assert inventory.eligible_files == 4
            assert inventory.excluded_files == 1

            reader = manager.reader_for(snapshot)
            assert reader.read_text("README.md") == "# Demo service\n"
            assert reader.read_text("app/main.py") == "print('hello')\n"
            assert reader.read_text(".env") == "APP_ENV=development\n"
        finally:
            manager.release(snapshot)

        assert snapshot_paths(manager) == []
        assert manager.managed_count == 0
        assert metadata_route.call_count == 1
        assert commits_route.call_count == 1
        assert archive_route.call_count == 1
        assert len(respx.calls) == 3
    finally:
        await provider.aclose()


@respx.mock
async def test_hostile_archive_fails_the_whole_snapshot(settings: Settings) -> None:
    respx.get(metadata_route_url()).mock(return_value=httpx.Response(200, json=repo_payload()))
    respx.get(commits_route_url()).mock(return_value=httpx.Response(200, json=commits_payload()))
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200,
            content=raw_zip([("../etc/passwd", b"root:x:0:0")]),
            headers={"content-type": "application/zip"},
        )
    )

    provider = GitHubProvider(settings)
    try:
        ref = provider.validate_url("https://github.com/acme/demo-service")
        metadata = await provider.get_metadata(ref)
        commit = await provider.resolve_commit(ref, metadata.default_branch)

        with pytest.raises(AppError) as error:
            await provider.fetch_snapshot(ref, commit.sha)

        assert error.value.code is ErrorCode.UNSAFE_ARCHIVE
        assert error.value.details["reason"] == "path_traversal"
        assert snapshot_paths(provider.snapshot_manager) == []
        assert provider.snapshot_manager.managed_count == 0
    finally:
        await provider.aclose()


@respx.mock
async def test_rate_limited_metadata_stops_the_pipeline(settings: Settings) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(429, headers={"retry-after": "60"})
    )

    provider = GitHubProvider(settings)
    try:
        ref = provider.validate_url("https://github.com/acme/demo-service")
        with pytest.raises(AppError) as error:
            await provider.get_metadata(ref)
    finally:
        await provider.aclose()

    assert error.value.code is ErrorCode.GITHUB_RATE_LIMITED
    assert error.value.http_status == 429
