"""Archive download: redirects, media types, byte limits, timeouts, cancellation."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time

import httpx
import pytest
import respx

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.storage.snapshot import SnapshotAbortedError, SnapshotManager
from tests.factories.builders import make_repository_ref, make_scan_policy
from tests.fixtures.github.archives import build_zip
from tests.fixtures.github.payloads import (
    COMMIT_SHA,
    archive_route_url,
    commit_payload,
    commits_route_url,
)
from tests.fixtures.github.snapshots import snapshot_paths

ZIP_BYTES = build_zip({"README.md": "# Demo\n", "src/app.py": "print('hi')\n"})


class _ChunkStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes], *, delay: float = 0.0) -> None:
        self._chunks = chunks
        self._delay = delay

    async def __aiter__(self):
        for chunk in self._chunks:
            if self._delay:
                await asyncio.sleep(self._delay)
            yield chunk


def _client_with(handler) -> httpx.AsyncClient:
    """Transport that serves the commit lookup plus the supplied archive handler."""

    def routed(request: httpx.Request) -> httpx.Response:
        if "/commits/" in request.url.path:
            return httpx.Response(200, json=commit_payload())
        return handler(request)

    return httpx.AsyncClient(transport=httpx.MockTransport(routed))


def _tiny_manager(settings: Settings, **policy_overrides: int) -> SnapshotManager:
    policy = make_scan_policy(**policy_overrides)
    return SnapshotManager(settings, policy=policy)


@respx.mock
async def test_archive_is_downloaded_from_the_pinned_commit(
    provider: GitHubProvider, commit_lookup
) -> None:
    commit_lookup()
    route = respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200, content=ZIP_BYTES, headers={"content-type": "application/zip"}
        )
    )

    snapshot = await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    try:
        assert route.call_count == 1
        assert str(route.calls.last.request.url) == archive_route_url()
        assert snapshot.commit_sha == COMMIT_SHA
        assert snapshot.archive_size_bytes == len(ZIP_BYTES)
        assert snapshot.file_count == 2
        assert snapshot.root_prefix == "demo-0123456/"
        assert snapshot.snapshot_ref.startswith("snapshots/")
    finally:
        provider.snapshot_manager.release(snapshot)


@respx.mock
async def test_request_count_does_not_scale_with_the_file_count(provider: GitHubProvider) -> None:
    commit_route = respx.get(f"{commits_route_url()}/{COMMIT_SHA}").mock(
        return_value=httpx.Response(200, json=commit_payload())
    )
    archive_route = respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200,
            content=build_zip({f"src/module_{index}.py": "x = 1\n" for index in range(200)}),
            headers={"content-type": "application/zip"},
        )
    )

    snapshot = await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    try:
        assert snapshot.file_count == 200
        assert commit_route.call_count == 1
        assert archive_route.call_count == 1
        assert len(respx.calls) == 2
    finally:
        provider.snapshot_manager.release(snapshot)


@respx.mock
async def test_archive_request_never_carries_the_token(settings_factory, commit_lookup) -> None:
    settings: Settings = settings_factory(github_token="ghp_test_token_value")
    commit_lookup()
    async with GitHubProvider(settings) as provider:
        route = respx.get(archive_route_url()).mock(
            return_value=httpx.Response(
                200, content=ZIP_BYTES, headers={"content-type": "application/zip"}
            )
        )
        snapshot = await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)
        provider.snapshot_manager.release(snapshot)

    assert "authorization" not in route.calls.last.request.headers


@respx.mock
async def test_redirect_to_a_trusted_host_is_followed(
    provider: GitHubProvider, commit_lookup
) -> None:
    commit_lookup()
    target = f"https://codeload.github.com/mirror/acme-demo-service/zip/{COMMIT_SHA}"
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(302, headers={"location": target})
    )
    respx.get(target).mock(
        return_value=httpx.Response(
            200, content=ZIP_BYTES, headers={"content-type": "application/zip"}
        )
    )

    snapshot = await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    try:
        assert snapshot.file_count == 2
        # commit lookup + first hop + redirected hop
        assert len(respx.calls) == 3
    finally:
        provider.snapshot_manager.release(snapshot)


@respx.mock
async def test_redirect_to_an_untrusted_host_is_rejected(
    provider: GitHubProvider, commit_lookup
) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            302, headers={"location": "https://evil.example.com/payload.zip"}
        )
    )

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "untrusted_redirect"
    assert error.value.details["host"] == "evil.example.com"
    assert snapshot_paths(provider.snapshot_manager) == []


@pytest.mark.parametrize(
    ("location", "reason"),
    [
        ("http://codeload.github.com/acme/demo-service/zip/x", "insecure_redirect"),
        ("https://codeload.github.com:8443/x.zip", "redirect_with_port"),
        ("https://user:pass@codeload.github.com/x.zip", "redirect_with_credentials"),
        ("https://github.com.evil.com/x.zip", "untrusted_redirect"),
    ],
)
@respx.mock
async def test_redirect_hops_are_validated(
    provider: GitHubProvider, commit_lookup, location: str, reason: str
) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(307, headers={"location": location})
    )

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == reason


@respx.mock
async def test_redirect_without_location_is_rejected(
    provider: GitHubProvider, commit_lookup
) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(return_value=httpx.Response(302))

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.details["reason"] == "redirect_without_location"


@respx.mock
async def test_too_many_redirects_are_rejected(provider: GitHubProvider, commit_lookup) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            302,
            headers={"location": f"https://codeload.github.com/acme/demo-service/zip/{COMMIT_SHA}"},
        )
    )

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.details["reason"] == "too_many_redirects"


@respx.mock
async def test_non_zip_content_type_is_rejected(provider: GitHubProvider, commit_lookup) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200, text="<html>login required</html>", headers={"content-type": "text/html"}
        )
    )

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "unexpected_content_type"


@respx.mock
async def test_html_body_disguised_as_octet_stream_is_rejected(
    provider: GitHubProvider, commit_lookup
) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(
            200, text="<html>nope</html>", headers={"content-type": "application/octet-stream"}
        )
    )

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.details["reason"] == "not_a_zip"


@respx.mock
async def test_empty_body_is_rejected(provider: GitHubProvider, commit_lookup) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(200, content=b"", headers={"content-type": "application/zip"})
    )

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.details["reason"] == "empty_body"


async def test_content_length_over_the_limit_is_rejected_early(settings: Settings) -> None:
    manager = _tiny_manager(settings, max_archive_bytes=1024, max_extracted_bytes=4096)
    provider = GitHubProvider(settings, snapshots=manager)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "application/zip", "content-length": str(10_000)},
            content=ZIP_BYTES,
        )

    provider = GitHubProvider(settings, snapshots=manager, client=_client_with(handler))
    try:
        with pytest.raises(AppError) as error:
            await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)
    finally:
        await provider.aclose()

    assert error.value.code is ErrorCode.REPOSITORY_TOO_LARGE
    assert error.value.details["reason"] == "content_length"
    assert len(calls) == 1
    assert snapshot_paths(manager) == []


async def test_streamed_size_over_the_limit_is_rejected(settings: Settings) -> None:
    manager = _tiny_manager(settings, max_archive_bytes=1024, max_extracted_bytes=4096)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/zip"},
            stream=_ChunkStream([ZIP_BYTES[:100], b"\0" * 4096]),
        )

    provider = GitHubProvider(settings, snapshots=manager, client=_client_with(handler))
    try:
        with pytest.raises(AppError) as error:
            await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)
    finally:
        await provider.aclose()

    assert error.value.code is ErrorCode.REPOSITORY_TOO_LARGE
    assert error.value.details["reason"] == "archive_size"
    assert snapshot_paths(manager) == []


async def test_download_timeout_is_reported_and_partial_file_removed(settings_factory) -> None:
    settings: Settings = settings_factory(github_timeout_seconds=0.05)
    manager = SnapshotManager(settings)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/zip"},
            stream=_ChunkStream([ZIP_BYTES[:10]] * 10, delay=0.05),
        )

    provider = GitHubProvider(settings, snapshots=manager, client=_client_with(handler))
    try:
        with pytest.raises(AppError) as error:
            await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)
    finally:
        await provider.aclose()

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "timeout"
    assert snapshot_paths(manager) == []


class _BlockingManager(SnapshotManager):
    """Manager whose extraction blocks until its workspace is cancelled."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.entered = threading.Event()
        self.worker_saw_live_root = threading.Event()

    def materialize(
        self,
        *,
        ref,
        commit,
        workspace,
        archive_size_bytes: int,
    ):
        self.entered.set()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not workspace.cancelled:
            time.sleep(0.005)
        if workspace.root.is_dir():
            self.worker_saw_live_root.set()
        raise SnapshotAbortedError("extraction cancelled")


async def test_cancellation_during_extraction_waits_for_the_worker(settings: Settings) -> None:
    """The workspace must never be deleted while the extractor still runs."""
    manager = _BlockingManager(settings)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/zip"},
            content=ZIP_BYTES,
        )

    provider = GitHubProvider(settings, snapshots=manager, client=_client_with(handler))
    task = asyncio.ensure_future(provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA))
    try:
        assert await asyncio.to_thread(manager.entered.wait, 5.0) is True
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

        assert task.cancelled() is True
        assert manager.worker_saw_live_root.is_set() is True
        assert manager.managed_count == 0
        assert snapshot_paths(manager) == []
    finally:
        await provider.aclose()


async def test_cancellation_during_download_cleans_up(settings: Settings) -> None:
    manager = SnapshotManager(settings)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/zip"},
            stream=_ChunkStream([ZIP_BYTES[:10]] * 100, delay=0.02),
        )

    provider = GitHubProvider(settings, snapshots=manager, client=_client_with(handler))
    task = asyncio.ensure_future(provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA))
    await asyncio.sleep(0.05)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task

    try:
        assert task.cancelled() is True
        assert manager.managed_count == 0
        assert snapshot_paths(manager) == []
    finally:
        await provider.aclose()


@respx.mock
async def test_server_error_during_download_is_reported(
    provider: GitHubProvider, commit_lookup
) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(return_value=httpx.Response(500))

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["stage"] == "archive"


@respx.mock
async def test_rate_limited_download_is_reported(provider: GitHubProvider, commit_lookup) -> None:
    commit_lookup()
    respx.get(archive_route_url()).mock(
        return_value=httpx.Response(429, headers={"retry-after": "30"})
    )

    with pytest.raises(AppError) as error:
        await provider.fetch_snapshot(make_repository_ref(), COMMIT_SHA)

    assert error.value.code is ErrorCode.GITHUB_RATE_LIMITED
    assert error.value.details["retry_after_seconds"] == 30
