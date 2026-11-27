"""Real GitHub REST provider.

Flow implemented here (all requests are pinned to a commit SHA before any
source code is downloaded):

``validate_url`` → ``RepositoryRef``
``get_metadata`` → ``RepositoryMetadata`` (public repositories only)
``resolve_commit`` → ``CommitInfo`` (one API call, never per file)
``fetch_snapshot`` → ``RepositorySnapshot`` (codeload ZIP, streamed to disk)

Security posture: the token is only ever sent to the configured API host, every
redirect hop is re-validated against a fixed host allow-list, and the archive is
written to a task-isolated workspace with a hard byte budget instead of being
buffered in memory.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Mapping
from contextlib import suppress
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Final
from urllib.parse import urljoin, urlsplit

import httpx
from pydantic import ValidationError

from app.core.clock import SystemClock
from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.core.limits import MAX_COMMIT_MESSAGE_LENGTH
from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import CommitInfo, RepositoryMetadata, RepositoryRef
from app.domain.models.snapshot import RepositorySnapshot
from app.domain.ports.support import Clock
from app.infrastructure.providers.url import parse_github_url
from app.infrastructure.storage.snapshot import (
    SnapshotAbortedError,
    SnapshotManager,
    SnapshotWorkspace,
)

logger = logging.getLogger("repolens.github")

_PROVIDER_USER_AGENT: Final[str] = "RepoLens/1.0"
_API_VERSION: Final[str] = "2022-11-28"
_SHA_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")
_MAX_REDIRECTS: Final[int] = 5
_DOWNLOAD_CHUNK: Final[int] = 64 * 1024
_CANCEL_DRAIN_SECONDS: Final[float] = 5.0
_MAX_CACHED_COMMITS: Final[int] = 64

_REDIRECT_STATUSES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})
#: Media types GitHub codeload is known to answer with.
_ACCEPTED_ARCHIVE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "application/zip",
        "application/x-zip-compressed",
        "application/x-zip",
        "application/octet-stream",
        "binary/octet-stream",
    }
)
_ZIP_MAGIC_SUFFIXES: Final[frozenset[bytes]] = frozenset({b"\x03\x04", b"\x05\x06", b"\x07\x08"})
_PRIVATE_VISIBILITIES: Final[frozenset[str]] = frozenset({"private", "internal"})


def _int_header(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        parsed = int(value.strip())
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _parse_rfc3339(value: str) -> datetime:
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = f"{text[:-1]}+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _looks_like_zip(prefix: bytes) -> bool:
    return len(prefix) >= 4 and prefix[:2] == b"PK" and prefix[2:4] in _ZIP_MAGIC_SUFFIXES


class GitHubProvider:
    """``RepositoryProvider`` implementation backed by the public GitHub API."""

    provider = RepositoryProviderName.GITHUB

    def __init__(
        self,
        settings: Settings,
        *,
        snapshots: SnapshotManager | None = None,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._settings = settings
        self._clock = clock or SystemClock()
        self._snapshots = snapshots or SnapshotManager(settings, clock=self._clock)
        self._owns_snapshots = snapshots is None
        self._api_base = settings.github_api_base_url.rstrip("/")
        self._archive_base = settings.github_archive_base_url.rstrip("/")
        self._trusted_hosts = self._build_trusted_hosts(
            settings.github_api_base_url, settings.github_archive_base_url
        )
        self._timeout = float(settings.github_timeout_seconds)
        self._client = client
        self._transport = transport
        self._owns_client = client is None
        self._client_lock = asyncio.Lock()
        self._commits: dict[tuple[str, str], CommitInfo] = {}

    # -- lifecycle -------------------------------------------------------
    async def __aenter__(self) -> GitHubProvider:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        client = self._client
        self._client = None
        if client is not None and self._owns_client:
            await client.aclose()

    @property
    def snapshot_manager(self) -> SnapshotManager:
        return self._snapshots

    # -- RepositoryProvider ----------------------------------------------
    def validate_url(self, url: str) -> RepositoryRef:
        return parse_github_url(url)

    async def get_metadata(self, ref: RepositoryRef) -> RepositoryMetadata:
        payload = await self._get_json(
            f"{self._api_base}/repos/{ref.owner}/{ref.name}",
            stage="metadata",
        )
        if not isinstance(payload, Mapping):
            raise self._invalid_payload("metadata")
        return self._parse_metadata(payload)

    async def resolve_commit(self, ref: RepositoryRef, branch: str) -> CommitInfo:
        branch_name = _validate_branch(branch)
        payload = await self._get_json(
            f"{self._api_base}/repos/{ref.owner}/{ref.name}/commits",
            params={"sha": branch_name, "per_page": 1},
            stage="commit",
        )
        if not isinstance(payload, list):
            raise self._invalid_payload("commit")
        if not payload:
            raise AppError(
                ErrorCode.REPOSITORY_EMPTY,
                "Repository contains no commits",
                details={"reason": "no_commits"},
            )
        commit = self._parse_commit(payload[0], branch=branch_name)
        self._remember_commit(ref, commit)
        return commit

    async def _fetch_commit(self, ref: RepositoryRef, sha: str) -> CommitInfo:
        """Resolve one commit by SHA (single request, cached)."""
        payload = await self._get_json(
            f"{self._api_base}/repos/{ref.owner}/{ref.name}/commits/{sha}",
            stage="commit",
        )
        if not isinstance(payload, Mapping):
            raise self._invalid_payload("commit")
        commit = self._parse_commit(payload, branch=None)
        self._remember_commit(ref, commit)
        return commit

    async def fetch_snapshot(self, ref: RepositoryRef, commit_sha: str) -> RepositorySnapshot:
        sha = _require_sha(commit_sha)
        commit = self._commits.get((ref.full_name, sha))
        if commit is None:
            # Normal flow: resolve_commit() already cached the commit. When a
            # caller passes a bare SHA, resolve its metadata once (never per
            # file) so the snapshot never carries a fabricated timestamp.
            commit = await self._fetch_commit(ref, sha)

        workspace = self._snapshots.allocate()
        try:
            archive_size = await self._download_archive(ref, sha, workspace.archive_path)
            return await self._materialise(
                ref=ref,
                commit=commit,
                workspace=workspace,
                archive_size=archive_size,
            )
        except BaseException:
            self._snapshots.discard(workspace)
            raise

    # -- HTTP plumbing ---------------------------------------------------
    @staticmethod
    def _build_trusted_hosts(*bases: str) -> frozenset[str]:
        hosts = {"api.github.com", "codeload.github.com"}
        for base in bases:
            parsed = urlsplit(base)
            if parsed.scheme.lower() != "https" or not parsed.hostname:
                raise ValueError("GitHub base URLs must be absolute https URLs")
            if parsed.username or parsed.password:
                raise ValueError("GitHub base URLs must not embed credentials")
            hosts.add(parsed.hostname.lower())
        return frozenset(hosts)

    async def _ensure_client(self) -> httpx.AsyncClient:
        client = self._client
        if client is not None:
            return client
        async with self._client_lock:
            if self._client is None:
                self._client = httpx.AsyncClient(
                    timeout=httpx.Timeout(
                        connect=min(10.0, self._timeout),
                        read=self._timeout,
                        write=self._timeout,
                        pool=self._timeout,
                    ),
                    follow_redirects=False,
                    transport=self._transport,
                    headers={"user-agent": _PROVIDER_USER_AGENT},
                )
            return self._client

    def _api_headers(self) -> dict[str, str]:
        headers = {
            "accept": "application/vnd.github+json",
            "x-github-api-version": _API_VERSION,
            "user-agent": _PROVIDER_USER_AGENT,
        }
        token = self._settings.github_token_value
        if token:
            headers["authorization"] = f"Bearer {token}"
        return headers

    @staticmethod
    def _download_headers() -> dict[str, str]:
        # Deliberately no Authorization header: archive traffic never carries it.
        return {
            "accept": "application/zip, application/octet-stream",
            "user-agent": _PROVIDER_USER_AGENT,
            "accept-encoding": "identity",
        }

    async def _get_json(
        self,
        url: str,
        *,
        stage: str,
        params: Mapping[str, str | int] | None = None,
    ) -> object:
        client = await self._ensure_client()
        try:
            async with asyncio.timeout(self._timeout):
                response = await client.get(url, params=params, headers=self._api_headers())
        except TimeoutError as exc:
            raise self._upstream_error(stage, "timeout") from exc
        except httpx.TimeoutException as exc:
            raise self._upstream_error(stage, "timeout") from exc
        except httpx.HTTPError as exc:
            raise self._upstream_error(stage, "network") from exc

        self._raise_for_status(response.status_code, response.headers, stage=stage)
        try:
            payload = response.json()
        except ValueError as exc:
            raise self._invalid_payload(stage) from exc
        if not isinstance(payload, (dict, list)):
            raise self._invalid_payload(stage)
        return payload

    def _raise_for_status(self, status: int, headers: httpx.Headers, *, stage: str) -> None:
        if status < 400:
            return
        retry_after = _int_header(headers.get("retry-after"))
        remaining = headers.get("x-ratelimit-remaining")
        reset = _int_header(headers.get("x-ratelimit-reset"))
        if status == 429 or (status == 403 and (remaining == "0" or retry_after is not None)):
            details: dict[str, str | int | float | bool] = {"stage": stage, "status": status}
            if retry_after is not None:
                details["retry_after_seconds"] = retry_after
            if reset is not None:
                details["rate_limit_reset_epoch"] = reset
            raise AppError(
                ErrorCode.GITHUB_RATE_LIMITED,
                "GitHub API rate limit exceeded",
                details=details,
            )
        if status in {401, 403, 404, 451}:
            raise AppError(
                ErrorCode.REPOSITORY_NOT_FOUND,
                "Repository does not exist or is inaccessible",
                details={"stage": stage, "status": status},
            )
        if status == 409:
            raise AppError(
                ErrorCode.REPOSITORY_EMPTY,
                "Repository contains no commits",
                details={"stage": stage, "status": status},
            )
        if status in {400, 422}:
            raise AppError(
                ErrorCode.INVALID_REQUEST,
                "GitHub rejected the request",
                details={"stage": stage, "status": status},
            )
        raise self._upstream_error(stage, "server_error", status=status)

    # -- payload parsing -------------------------------------------------
    def _parse_metadata(self, payload: Mapping[str, object]) -> RepositoryMetadata:
        provider_id = payload.get("id")
        if not isinstance(provider_id, int) or isinstance(provider_id, bool) or provider_id <= 0:
            raise self._invalid_payload("metadata")

        owner_block = payload.get("owner")
        if not isinstance(owner_block, Mapping):
            raise self._invalid_payload("metadata")
        owner = owner_block.get("login")
        name = payload.get("name")
        if not isinstance(owner, str) or not owner.strip() or not isinstance(name, str):
            raise self._invalid_payload("metadata")
        if not name.strip():
            raise self._invalid_payload("metadata")

        is_private = payload.get("private")
        if not isinstance(is_private, bool):
            raise self._invalid_payload("metadata")
        visibility = payload.get("visibility")
        if isinstance(visibility, str) and visibility.strip().lower() in _PRIVATE_VISIBILITIES:
            is_private = True
        if is_private:
            # A configured token must never widen the scan scope to private repos.
            raise AppError(
                ErrorCode.REPOSITORY_NOT_FOUND,
                "Only public repositories can be scanned",
                details={"reason": "private_repository"},
            )

        default_branch = payload.get("default_branch")
        if not isinstance(default_branch, str) or not default_branch.strip():
            raise AppError(
                ErrorCode.REPOSITORY_EMPTY,
                "Repository contains no commits",
                details={"reason": "no_default_branch"},
            )
        default_branch = default_branch.strip()
        if len(default_branch) > 255 or any(ord(char) < 32 for char in default_branch):
            raise self._invalid_payload("metadata")

        normalized_owner = owner.strip().lower()
        normalized_name = name.strip().lower()
        try:
            return RepositoryMetadata(
                provider=RepositoryProviderName.GITHUB,
                provider_repository_id=provider_id,
                owner=normalized_owner,
                name=normalized_name,
                full_name=f"{normalized_owner}/{normalized_name}",
                default_branch=default_branch,
                description=_truncate(_optional_str(payload.get("description")), 1000),
                is_private=is_private,
                is_archived=bool(payload.get("archived")),
                is_fork=bool(payload.get("fork")),
                primary_language=_truncate(_optional_str(payload.get("language")), 100),
                license_spdx_id=self._license_id(payload.get("license")),
                stars=_non_negative_int(payload.get("stargazers_count")),
                size_kb=_non_negative_int(payload.get("size")),
                # Rebuilt instead of trusted, so it is always a canonical https URL.
                html_url=f"https://github.com/{normalized_owner}/{normalized_name}",
                fetched_at=self._clock.now(),
            )
        except ValidationError as exc:
            raise self._invalid_payload("metadata") from exc

    @staticmethod
    def _license_id(block: object) -> str | None:
        if not isinstance(block, Mapping):
            return None
        spdx = block.get("spdx_id")
        if not isinstance(spdx, str):
            return None
        candidate = spdx.strip()
        if not candidate or candidate.upper() == "NOASSERTION":
            return None
        return candidate[:100]

    def _parse_commit(self, entry: object, *, branch: str) -> CommitInfo:
        if not isinstance(entry, Mapping):
            raise self._invalid_payload("commit")
        sha = entry.get("sha")
        if not isinstance(sha, str) or not _SHA_RE.match(sha):
            raise self._invalid_payload("commit")

        inner = entry.get("commit")
        if not isinstance(inner, Mapping):
            raise self._invalid_payload("commit")
        committed_at = self._commit_timestamp(inner)

        message = inner.get("message")
        if not isinstance(message, str):
            message = ""
        author_block = inner.get("author")
        author_name = None
        if isinstance(author_block, Mapping):
            candidate = author_block.get("name")
            if isinstance(candidate, str) and candidate.strip():
                author_name = candidate.strip()
        if author_name is None:
            login_block = entry.get("author")
            if isinstance(login_block, Mapping):
                login = login_block.get("login")
                if isinstance(login, str) and login.strip():
                    author_name = login.strip()

        return CommitInfo(
            sha=sha,
            branch=branch,
            committed_at=committed_at,
            message=message[:MAX_COMMIT_MESSAGE_LENGTH],
            author_name=_truncate(author_name, 200),
        )

    @staticmethod
    def _commit_timestamp(inner: Mapping[str, object]) -> datetime:
        for key in ("committer", "author"):
            block = inner.get(key)
            if isinstance(block, Mapping):
                raw = block.get("date")
                if isinstance(raw, str):
                    with suppress(ValueError):
                        return _parse_rfc3339(raw)
        raise GitHubProvider._invalid_payload("commit")

    def _remember_commit(self, ref: RepositoryRef, commit: CommitInfo) -> None:
        if len(self._commits) >= _MAX_CACHED_COMMITS:
            self._commits.clear()
        self._commits[(ref.full_name, commit.sha)] = commit

    # -- archive download ------------------------------------------------
    def _archive_url(self, ref: RepositoryRef, sha: str) -> str:
        return f"{self._archive_base}/{ref.owner}/{ref.name}/zip/{sha}"

    async def _download_archive(self, ref: RepositoryRef, sha: str, destination: Path) -> int:
        url = self._archive_url(ref, sha)
        completed = False
        try:
            async with asyncio.timeout(self._timeout):
                size = await self._stream_archive(url, destination)
            completed = True
            return size
        except TimeoutError as exc:
            raise self._download_error("timeout") from exc
        except httpx.TimeoutException as exc:
            raise self._download_error("timeout") from exc
        except httpx.HTTPError as exc:
            raise self._download_error("network") from exc
        finally:
            if not completed:
                # Never leave a partial archive behind.
                with suppress(OSError):
                    destination.unlink()

    async def _stream_archive(self, url: str, destination: Path) -> int:
        client = await self._ensure_client()
        current = url
        for _ in range(_MAX_REDIRECTS + 1):
            request = client.build_request("GET", current, headers=self._download_headers())
            response = await client.send(request, stream=True)
            try:
                if response.status_code in _REDIRECT_STATUSES:
                    location = response.headers.get("location")
                    if not location:
                        raise self._download_error("redirect_without_location")
                    current = self._trusted_redirect(current, location)
                    continue
                self._raise_for_status(response.status_code, response.headers, stage="archive")
                self._check_archive_content_type(response.headers)
                return await self._write_archive_body(response, destination)
            finally:
                await response.aclose()
        raise self._download_error("too_many_redirects")

    def _trusted_redirect(self, current: str, location: str) -> str:
        target = urljoin(current, location.strip())
        try:
            parts = urlsplit(target)
        except ValueError as exc:
            raise self._download_error("invalid_redirect") from exc
        if parts.scheme.lower() != "https":
            raise self._download_error("insecure_redirect")
        if parts.username or parts.password:
            raise self._download_error("redirect_with_credentials")
        try:
            port = parts.port
        except ValueError as exc:
            raise self._download_error("invalid_redirect") from exc
        if port not in (None, 443):
            raise self._download_error("redirect_with_port")
        host = (parts.hostname or "").lower()
        if not host.isascii() or host not in self._trusted_hosts:
            raise AppError(
                ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
                "Failed to download repository snapshot",
                details={"reason": "untrusted_redirect", "host": host[:64]},
            )
        return target

    @staticmethod
    def _check_archive_content_type(headers: httpx.Headers) -> None:
        raw = headers.get("content-type", "")
        media = raw.split(";", 1)[0].strip().lower()
        if media and media not in _ACCEPTED_ARCHIVE_TYPES:
            raise AppError(
                ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
                "Failed to download repository snapshot",
                details={"reason": "unexpected_content_type"},
            )

    async def _write_archive_body(self, response: httpx.Response, destination: Path) -> int:
        limit = self._snapshots.policy.max_archive_bytes
        declared = _int_header(response.headers.get("content-length"))
        if declared is not None and declared > limit:
            raise AppError(
                ErrorCode.REPOSITORY_TOO_LARGE,
                "Repository archive exceeds the configured limits",
                details={"reason": "content_length", "limit": limit},
            )

        total = 0
        prefix = b""
        with destination.open("xb") as handle:
            async for chunk in response.aiter_bytes(_DOWNLOAD_CHUNK):
                if not chunk:
                    continue
                total += len(chunk)
                if total > limit:
                    raise AppError(
                        ErrorCode.REPOSITORY_TOO_LARGE,
                        "Repository archive exceeds the configured limits",
                        details={"reason": "archive_size", "limit": limit},
                    )
                if len(prefix) < 4:
                    prefix += chunk[: 4 - len(prefix)]
                    if len(prefix) >= 4 and not _looks_like_zip(prefix):
                        raise self._download_error("not_a_zip")
                handle.write(chunk)

        if total == 0:
            raise self._download_error("empty_body")
        if not _looks_like_zip(prefix):
            raise self._download_error("not_a_zip")
        return total

    # -- extraction worker -----------------------------------------------
    async def _materialise(
        self,
        *,
        ref: RepositoryRef,
        commit: CommitInfo,
        workspace: SnapshotWorkspace,
        archive_size: int,
    ) -> RepositorySnapshot:
        loop = asyncio.get_running_loop()
        task = asyncio.ensure_future(
            loop.run_in_executor(
                None,
                partial(
                    self._snapshots.materialize,
                    ref=ref,
                    commit=commit,
                    workspace=workspace,
                    archive_size_bytes=archive_size,
                ),
            )
        )
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            # Cooperative cancellation: the worker polls ``raise_if_cancelled``
            # while extracting, so it stops within a member/chunk boundary.
            workspace.request_cancel()
            if await self._drain_worker(task):
                self._snapshots.discard(workspace)
            else:  # pragma: no cover - only reachable on a wedged worker thread
                # Deleting files a live thread is still writing to would violate
                # the lifecycle invariant; leave the workspace to recovery.
                logger.warning(
                    "extraction worker did not stop in time; workspace retained",
                    extra={"context": {"snapshot_id": str(workspace.snapshot_id)}},
                )
            raise
        except SnapshotAbortedError as exc:
            self._snapshots.discard(workspace)
            raise asyncio.CancelledError() from exc
        except BaseException:
            self._snapshots.discard(workspace)
            raise

    @staticmethod
    async def _drain_worker(task: asyncio.Future[object]) -> bool:
        """Wait for the extraction worker; ``False`` means it is still running."""
        deadline = time.monotonic() + _CANCEL_DRAIN_SECONDS
        while not task.done():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=remaining)
            except asyncio.CancelledError:
                # A second cancellation must not orphan the worker.
                continue
            except TimeoutError:
                continue
            except BaseException:
                return True
        return True

    # -- error helpers ---------------------------------------------------
    @staticmethod
    def _download_error(reason: str) -> AppError:
        return AppError(
            ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
            "Failed to download repository snapshot",
            details={"stage": "archive", "reason": reason},
        )

    @staticmethod
    def _upstream_error(stage: str, reason: str, *, status: int | None = None) -> AppError:
        details: dict[str, str | int | float | bool] = {"stage": stage, "reason": reason}
        if status is not None:
            details["status"] = status
        return AppError(
            ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
            "GitHub request failed",
            details=details,
        )

    @staticmethod
    def _invalid_payload(stage: str) -> AppError:
        return AppError(
            ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
            "GitHub returned an unexpected response",
            details={"stage": stage, "reason": "invalid_payload"},
        )


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _truncate(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    return value[:limit]


def _non_negative_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _require_sha(commit_sha: str) -> str:
    if not isinstance(commit_sha, str) or not _SHA_RE.match(commit_sha):
        raise AppError(
            ErrorCode.INVALID_REQUEST,
            "commit_sha must be a 40 character lowercase hexadecimal SHA",
            details={"reason": "invalid_commit_sha"},
        )
    return commit_sha


def _validate_branch(branch: str) -> str:
    if not isinstance(branch, str):
        raise AppError(
            ErrorCode.INVALID_REQUEST,
            "branch must be a string",
            details={"reason": "invalid_branch"},
        )
    candidate = branch.strip()
    if (
        not candidate
        or len(candidate) > 255
        or any(ord(char) < 32 for char in candidate)
        or ".." in candidate
        or candidate.startswith("/")
        or candidate.endswith("/")
        or "\\" in candidate
    ):
        raise AppError(
            ErrorCode.INVALID_REQUEST,
            "branch name is invalid",
            details={"reason": "invalid_branch"},
        )
    return candidate


__all__ = ["GitHubProvider"]
