"""Repository identity and metadata value objects."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from pydantic import Field, StringConstraints, field_validator, model_validator

from app.domain.enums import RepositoryProviderName
from app.domain.models.common import DomainModel, HttpsUrl, UtcDateTime

NormalizedName = Annotated[
    str,
    StringConstraints(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9._-]*$"),
]


def _lower(value: object) -> object:
    return value.strip().lower() if isinstance(value, str) else value


class RepositoryRef(DomainModel):
    """Stable reference to a remote repository.

    ``owner`` / ``name`` are normalised (lowercase) for lookups only.
    ``provider_repository_id`` is the authoritative external identity and is
    only known after metadata resolution.
    """

    provider: RepositoryProviderName = RepositoryProviderName.GITHUB
    owner: NormalizedName
    name: NormalizedName
    canonical_url: HttpsUrl

    @field_validator("owner", "name", mode="before")
    @classmethod
    def _normalize_identity(cls, value: object) -> object:
        return _lower(value)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


class RepositoryMetadata(DomainModel):
    """Metadata as returned by the repository provider."""

    provider: RepositoryProviderName = RepositoryProviderName.GITHUB
    provider_repository_id: int = Field(gt=0)
    owner: NormalizedName
    name: NormalizedName
    full_name: str = Field(min_length=1, max_length=201)
    default_branch: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=1000)
    is_private: bool = False
    is_archived: bool = False
    is_fork: bool = False
    primary_language: str | None = Field(default=None, max_length=100)
    license_spdx_id: str | None = Field(default=None, max_length=100)
    stars: int = Field(default=0, ge=0)
    size_kb: int = Field(default=0, ge=0)
    html_url: HttpsUrl
    fetched_at: UtcDateTime

    @field_validator("owner", "name", mode="before")
    @classmethod
    def _normalize_identity(cls, value: object) -> object:
        return _lower(value)

    @property
    def scannable(self) -> bool:
        """Only public repositories may be scanned (security invariant)."""
        return not self.is_private


class Repository(DomainModel):
    """Persisted repository aggregate root."""

    id: UUID
    provider: RepositoryProviderName = RepositoryProviderName.GITHUB
    provider_repository_id: int = Field(gt=0)
    owner: NormalizedName
    name: NormalizedName
    full_name: str = Field(min_length=1, max_length=201)
    default_branch: str = Field(min_length=1, max_length=255)
    created_at: UtcDateTime
    updated_at: UtcDateTime
    last_scanned_at: UtcDateTime | None = None

    @field_validator("owner", "name", mode="before")
    @classmethod
    def _normalize_identity(cls, value: object) -> object:
        return _lower(value)

    @model_validator(mode="after")
    def _check_timestamps(self) -> Repository:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not precede created_at")
        if self.last_scanned_at is not None and self.last_scanned_at < self.created_at:
            raise ValueError("last_scanned_at must not precede created_at")
        return self


class CommitInfo(DomainModel):
    """A fully resolved commit. All downstream work is pinned to ``sha``."""

    sha: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
    branch: str | None = Field(default=None, max_length=255)
    committed_at: UtcDateTime
    message: str = Field(default="", max_length=10000)
    author_name: str | None = Field(default=None, max_length=200)


__all__ = [
    "CommitInfo",
    "NormalizedName",
    "Repository",
    "RepositoryMetadata",
    "RepositoryRef",
]
