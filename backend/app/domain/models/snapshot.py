"""Snapshot and file inventory models (immutable, archive-agnostic)."""

from __future__ import annotations

from typing import Self
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.domain.enums import ExcludedReason
from app.domain.models.common import (
    CommitSha,
    DomainModel,
    PosixRelativePath,
    Sha256Hex,
    UtcDateTime,
)
from app.domain.models.repository import CommitInfo, RepositoryRef


class RepositorySnapshot(DomainModel):
    """A materialised, read-only view of one commit.

    ``snapshot_ref`` is a server-controlled *relative* reference resolved
    against ``WORK_DIR``. Absolute paths and archive payloads are never stored
    in the domain model.
    """

    snapshot_id: UUID
    repository: RepositoryRef
    commit: CommitInfo
    snapshot_ref: PosixRelativePath
    root_prefix: str = Field(
        default="", max_length=512, description="Archive top-level directory that was stripped"
    )
    archive_size_bytes: int = Field(ge=0)
    extracted_size_bytes: int = Field(ge=0)
    file_count: int = Field(ge=0)
    fetched_at: UtcDateTime
    expires_at: UtcDateTime | None = None

    @model_validator(mode="after")
    def _check_snapshot(self) -> Self:
        if self.extracted_size_bytes > 0 and self.file_count == 0:
            raise ValueError("extracted_size_bytes > 0 requires at least one file entry")
        if self.expires_at is not None and self.expires_at <= self.fetched_at:
            raise ValueError("expires_at must be after fetched_at")
        return self

    @property
    def commit_sha(self) -> str:
        return self.commit.sha

    @property
    def compression_ratio(self) -> float:
        if self.archive_size_bytes <= 0:
            return 0.0
        return self.extracted_size_bytes / self.archive_size_bytes


class FileEntry(DomainModel):
    """One entry of the complete file index (including excluded/binary files)."""

    path: PosixRelativePath
    size_bytes: int = Field(ge=0)
    extension: str = Field(default="", max_length=32)
    is_text: bool
    encoding: str | None = Field(default=None, max_length=64)
    line_count: int | None = Field(default=None, ge=0)
    content_hash: Sha256Hex | None = None
    eligible: bool = True
    excluded_reason: ExcludedReason | None = None
    truncated: bool = False
    read_error: str | None = Field(default=None, max_length=200)

    @field_validator("extension")
    @classmethod
    def _normalize_extension(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized and not normalized.startswith("."):
            normalized = f".{normalized}"
        return normalized

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if self.eligible and self.excluded_reason is not None:
            raise ValueError("eligible files must not carry excluded_reason")
        if not self.eligible and self.excluded_reason is None:
            raise ValueError("ineligible files must declare excluded_reason")
        if not self.is_text and (self.encoding is not None or self.line_count is not None):
            raise ValueError("binary files must not declare encoding or line_count")
        if self.truncated and not self.eligible:
            raise ValueError("only eligible files can be truncated")
        return self

    @property
    def has_read_error(self) -> bool:
        return self.read_error is not None


class FileInventory(DomainModel):
    """Complete index of a snapshot.

    Includes every entry that survived archive validation — binary files,
    excluded files and unreadable files are present with explicit markers. Use
    :meth:`build` so the aggregate byte counters stay consistent.
    """

    commit_sha: CommitSha
    root_prefix: str = Field(default="", max_length=512)
    files: tuple[FileEntry, ...] = ()
    total_size_bytes: int = Field(default=0, ge=0)
    text_size_bytes: int = Field(default=0, ge=0)
    built_at: UtcDateTime

    @model_validator(mode="after")
    def _check_inventory(self) -> Self:
        paths = [entry.path for entry in self.files]
        if len(paths) != len(set(paths)):
            duplicates = sorted({path for path in paths if paths.count(path) > 1})
            raise ValueError(f"duplicate file paths in inventory: {duplicates[:5]}")
        expected_total = sum(entry.size_bytes for entry in self.files)
        if self.total_size_bytes != expected_total:
            raise ValueError(f"total_size_bytes must equal {expected_total}")
        expected_text = sum(entry.size_bytes for entry in self.files if entry.is_text)
        if self.text_size_bytes != expected_text:
            raise ValueError(f"text_size_bytes must equal {expected_text}")
        return self

    @classmethod
    def build(
        cls,
        *,
        commit_sha: str,
        files: tuple[FileEntry, ...],
        built_at,
        root_prefix: str = "",
    ) -> Self:
        return cls(
            commit_sha=commit_sha,
            root_prefix=root_prefix,
            files=files,
            total_size_bytes=sum(entry.size_bytes for entry in files),
            text_size_bytes=sum(entry.size_bytes for entry in files if entry.is_text),
            built_at=built_at,
        )

    @property
    def total_files(self) -> int:
        return len(self.files)

    @property
    def eligible_files(self) -> int:
        return sum(1 for entry in self.files if entry.eligible)

    @property
    def text_files(self) -> int:
        return sum(1 for entry in self.files if entry.is_text)

    @property
    def excluded_files(self) -> int:
        return sum(1 for entry in self.files if not entry.eligible)

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(entry.path for entry in self.files)

    def by_path(self) -> dict[str, FileEntry]:
        """Index for scanners. Built on demand; call once per scan."""
        return {entry.path: entry for entry in self.files}

    def eligible_entries(self) -> tuple[FileEntry, ...]:
        return tuple(entry for entry in self.files if entry.eligible)


__all__ = ["FileEntry", "FileInventory", "RepositorySnapshot"]
