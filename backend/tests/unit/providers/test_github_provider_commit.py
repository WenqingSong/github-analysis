"""Commit pinning: default branch -> immutable SHA (spec §5.2 / test items 3-4)."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.core.errors import AppError, ErrorCode
from app.infrastructure.providers.github import GitHubProvider
from tests.factories.builders import make_repository_ref
from tests.fixtures.github.archives import build_zip
from tests.fixtures.github.payloads import (
    COMMIT_SHA,
    archive_route_url,
    commit_payload,
    commits_payload,
    commits_route_url,
)


@respx.mock
async def test_resolve_commit_pins_the_branch_sha(provider: GitHubProvider) -> None:
    route = respx.get(commits_route_url()).mock(
        return_value=httpx.Response(200, json=commits_payload())
    )

    commit = await provider.resolve_commit(make_repository_ref(), "main")

    assert route.call_count == 1
    request = route.calls.last.request
    assert request.url.params["sha"] == "main"
    assert request.url.params["per_page"] == "1"
    assert commit.sha == COMMIT_SHA
    assert commit.branch == "main"
    assert commit.message == "Initial commit"
    assert commit.author_name == "Fixture Author"
    assert commit.committed_at.year == 2026
    assert commit.committed_at.tzinfo is not None


@respx.mock
async def test_commit_for_a_branch_with_a_slash_is_query_encoded(provider: GitHubProvider) -> None:
    route = respx.get(commits_route_url()).mock(
        return_value=httpx.Response(200, json=commits_payload())
    )

    await provider.resolve_commit(make_repository_ref(), "feature/login")

    assert route.calls.last.request.url.params["sha"] == "feature/login"


@respx.mock
async def test_empty_commit_list_means_empty_repository(provider: GitHubProvider) -> None:
    respx.get(commits_route_url()).mock(return_value=httpx.Response(200, json=[]))

    with pytest.raises(AppError) as error:
        await provider.resolve_commit(make_repository_ref(), "main")

    assert error.value.code is ErrorCode.REPOSITORY_EMPTY


@respx.mock
async def test_invalid_sha_in_payload_is_rejected(provider: GitHubProvider) -> None:
    payload = commit_payload(sha="not-a-sha")
    respx.get(commits_route_url()).mock(return_value=httpx.Response(200, json=payload))

    with pytest.raises(AppError) as error:
        await provider.resolve_commit(make_repository_ref(), "main")

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "invalid_payload"


@respx.mock
async def test_missing_repository_on_commit_lookup(provider: GitHubProvider) -> None:
    respx.get(commits_route_url()).mock(return_value=httpx.Response(404))

    with pytest.raises(AppError) as error:
        await provider.resolve_commit(make_repository_ref(), "main")

    assert error.value.code is ErrorCode.REPOSITORY_NOT_FOUND


async def test_invalid_branch_name_is_rejected_before_any_request(provider: GitHubProvider) -> None:
    with respx.mock:
        route = respx.get(commits_route_url()).mock(return_value=httpx.Response(200, json=[]))
        with pytest.raises(AppError) as error:
            await provider.resolve_commit(make_repository_ref(), "../main")

    assert error.value.code is ErrorCode.INVALID_REQUEST
    assert route.call_count == 0


@respx.mock
async def test_snapshot_uses_the_resolved_commit_metadata(provider: GitHubProvider) -> None:
    respx.get(commits_route_url()).mock(return_value=httpx.Response(200, json=commits_payload()))
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200,
            content=build_zip({"README.md": "# Demo\n"}),
            headers={"content-type": "application/zip"},
        )
    )

    commit = await provider.resolve_commit(make_repository_ref(), "main")
    snapshot = await provider.fetch_snapshot(make_repository_ref(), commit.sha)

    try:
        assert snapshot.commit.sha == COMMIT_SHA
        assert snapshot.commit.message == "Initial commit"
        assert snapshot.commit.branch == "main"
        assert len(respx.calls) == 2
    finally:
        provider.snapshot_manager.release(snapshot)


@respx.mock
async def test_snapshot_without_resolved_commit_resolves_it_once(provider: GitHubProvider) -> None:
    commit_route = respx.get(f"{commits_route_url()}/{COMMIT_SHA}").mock(
        return_value=httpx.Response(200, json=commit_payload())
    )
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200,
            content=build_zip({"README.md": "# Demo\n"}),
            headers={"content-type": "application/zip"},
        )
    )

    snapshot = await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    try:
        assert snapshot.commit.sha == COMMIT_SHA
        assert snapshot.commit.message == "Initial commit"
        assert snapshot.commit.author_name == "Fixture Author"
        assert snapshot.commit.branch is None
        assert commit_route.call_count == 1
    finally:
        provider.snapshot_manager.release(snapshot)


@respx.mock
async def test_snapshot_reuses_the_cached_commit_metadata(provider: GitHubProvider) -> None:
    commit_route = respx.get(f"{commits_route_url()}/{COMMIT_SHA}").mock(
        return_value=httpx.Response(200, json=commit_payload())
    )
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200,
            content=build_zip({"README.md": "# Demo\n"}),
            headers={"content-type": "application/zip"},
        )
    )

    first = await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)
    second = await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    try:
        assert commit_route.call_count == 1
        assert first.commit == second.commit
    finally:
        provider.snapshot_manager.release(first)
        provider.snapshot_manager.release(second)


@pytest.mark.parametrize("sha", ["", "ABC", "0" * 39, "0" * 41, "../" + "0" * 37])
async def test_invalid_commit_sha_is_rejected(provider: GitHubProvider, sha: str) -> None:
    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), sha)

    assert error.value.code is ErrorCode.INVALID_REQUEST
