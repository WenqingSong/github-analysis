"""Remote repository access port (BE-02 implementation: GitHub REST + ZIP)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import (
    CommitInfo,
    RepositoryMetadata,
    RepositoryRef,
)
from app.domain.models.snapshot import RepositorySnapshot


@runtime_checkable
class RepositoryProvider(Protocol):
    """Fetch metadata and an immutable snapshot for a public repository.

    Failure semantics (all raise :class:`app.core.errors.AppError` subclasses):

    * ``INVALID_REPOSITORY_URL`` — URL is not a supported public HTTPS URL.
    * ``UNSUPPORTED_PROVIDER`` — host is not GitHub.
    * ``REPOSITORY_NOT_FOUND`` — 404, private or inaccessible.
    * ``GITHUB_RATE_LIMITED`` — 403/429 with rate-limit headers.
    * ``REPOSITORY_TOO_LARGE`` — archive/file limits exceeded.
    * ``SNAPSHOT_DOWNLOAD_FAILED`` — transport failure or non-ZIP payload.
    * ``UNSAFE_ARCHIVE`` — traversal, symlink or zip-bomb attempt.

    Implementations must never install repository dependencies, execute
    repository code, or follow archive symlinks outside the snapshot root.
    """

    provider: RepositoryProviderName

    def validate_url(self, url: str) -> RepositoryRef:
        """Normalise and validate a public repository URL (synchronous)."""
        ...

    async def get_metadata(self, ref: RepositoryRef) -> RepositoryMetadata: ...

    async def resolve_commit(self, ref: RepositoryRef, branch: str) -> CommitInfo: ...

    async def fetch_snapshot(self, ref: RepositoryRef, commit_sha: str) -> RepositorySnapshot: ...


__all__ = ["RepositoryProvider"]
