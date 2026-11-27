"""Metadata resolution, private-repo refusal and GitHub error mapping (spec §5.2)."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.infrastructure.providers.github import GitHubProvider
from tests.factories.builders import make_repository_ref
from tests.fixtures.github.payloads import metadata_route_url, repo_payload


@respx.mock
async def test_metadata_is_parsed_from_the_rest_payload(provider: GitHubProvider) -> None:
    route = respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(200, json=repo_payload())
    )

    metadata = await provider.get_metadata(make_repository_ref())

    assert route.call_count == 1
    assert len(respx.calls) == 1
    assert metadata.provider_repository_id == 424242
    assert metadata.owner == "acme"
    assert metadata.name == "demo-service"
    assert metadata.full_name == "acme/demo-service"
    assert metadata.default_branch == "main"
    assert metadata.description == "Fixture repository"
    assert metadata.primary_language == "Python"
    assert metadata.license_spdx_id == "MIT"
    assert metadata.stars == 7
    assert metadata.size_kb == 128
    assert metadata.is_private is False
    assert metadata.is_archived is False
    assert metadata.is_fork is False
    assert metadata.scannable is True
    assert metadata.html_url == "https://github.com/acme/demo-service"
    assert metadata.fetched_at.tzinfo is not None

    request = route.calls.last.request
    assert request.headers["user-agent"]
    assert request.headers["x-github-api-version"] == "2022-11-28"
    assert "authorization" not in request.headers


@respx.mock
async def test_token_is_sent_to_the_api_host(
    settings_factory,
) -> None:
    settings: Settings = settings_factory(github_token="ghp_test_token_value")
    async with GitHubProvider(settings) as provider:
        route = respx.get(metadata_route_url()).mock(
            return_value=httpx.Response(200, json=repo_payload())
        )
        await provider.get_metadata(make_repository_ref())

    assert route.calls.last.request.headers["authorization"] == "Bearer ghp_test_token_value"


@respx.mock
async def test_private_repository_is_refused_even_with_a_token(settings_factory) -> None:
    settings: Settings = settings_factory(github_token="ghp_test_token_value")
    async with GitHubProvider(settings) as provider:
        respx.get(metadata_route_url()).mock(
            return_value=httpx.Response(200, json=repo_payload(private=True, visibility="private"))
        )
        with pytest.raises(AppError) as error:
            await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.REPOSITORY_NOT_FOUND
    assert error.value.details["reason"] == "private_repository"


@respx.mock
async def test_internal_visibility_is_treated_as_private(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(200, json=repo_payload(visibility="internal"))
    )

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.REPOSITORY_NOT_FOUND


@respx.mock
async def test_missing_repository_maps_to_not_found(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(404, json={"message": "Not Found"})
    )

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.REPOSITORY_NOT_FOUND


@respx.mock
async def test_empty_repository_conflict_maps_to_repository_empty(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(409, json={"message": "Git Repository is empty."})
    )

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.REPOSITORY_EMPTY


@respx.mock
async def test_missing_default_branch_is_an_empty_repository(provider: GitHubProvider) -> None:
    payload = repo_payload()
    payload.pop("default_branch")
    respx.get(metadata_route_url()).mock(return_value=httpx.Response(200, json=payload))

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.REPOSITORY_EMPTY
    assert error.value.details["reason"] == "no_default_branch"


@respx.mock
async def test_rate_limit_on_403_exposes_retry_after(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(
            403,
            json={"message": "API rate limit exceeded"},
            headers={
                "x-ratelimit-remaining": "0",
                "x-ratelimit-reset": "1767225600",
                "retry-after": "42",
            },
        )
    )

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.GITHUB_RATE_LIMITED
    assert error.value.http_status == 429
    assert error.value.details["retry_after_seconds"] == 42
    assert error.value.details["rate_limit_reset_epoch"] == 1767225600


@respx.mock
async def test_429_is_rate_limited(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(429, headers={"retry-after": "60"})
    )

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.GITHUB_RATE_LIMITED
    assert error.value.details["retry_after_seconds"] == 60


@respx.mock
async def test_403_without_rate_limit_headers_is_not_found(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(403, json={"message": "Blocked"})
    )

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.REPOSITORY_NOT_FOUND


@respx.mock
async def test_server_error_maps_to_download_failure(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(return_value=httpx.Response(503))

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["stage"] == "metadata"


@respx.mock
async def test_non_json_body_is_invalid_payload(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(200, text="<html>not json</html>")
    )

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "invalid_payload"


@respx.mock
async def test_invalid_payload_fields_are_rejected(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(return_value=httpx.Response(200, json=repo_payload(id=0)))

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "invalid_payload"


@respx.mock
async def test_noassertion_license_is_reported_as_absent(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(200, json=repo_payload(license={"spdx_id": "NOASSERTION"}))
    )

    metadata = await provider.get_metadata(make_repository_ref())

    assert metadata.license_spdx_id is None


@respx.mock
async def test_archived_repository_is_still_scannable(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(
        return_value=httpx.Response(200, json=repo_payload(archived=True, fork=True))
    )

    metadata = await provider.get_metadata(make_repository_ref())

    assert metadata.is_archived is True
    assert metadata.is_fork is True
    assert metadata.scannable is True


@respx.mock
async def test_network_error_maps_to_download_failure(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(side_effect=httpx.ConnectError("boom"))

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "network"


@respx.mock
async def test_read_timeout_maps_to_download_failure(provider: GitHubProvider) -> None:
    respx.get(metadata_route_url()).mock(side_effect=httpx.ReadTimeout("slow"))

    with pytest.raises(AppError) as error:
        await provider.get_metadata(make_repository_ref())

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "timeout"
