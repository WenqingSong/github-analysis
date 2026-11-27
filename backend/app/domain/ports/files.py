"""File access ports. Scanners never touch ZIPs or the filesystem directly."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from app.domain.models.snapshot import RepositorySnapshot


class FileReadError(Exception):
    """Base class for snapshot read failures (all are recoverable per file)."""


class FileNotEligibleError(FileReadError):
    """The entry is binary or excluded; scanners must skip it."""


class FileNotFoundInSnapshotError(FileReadError):
    """Path is not part of the snapshot inventory."""


class FileTooLargeError(FileReadError):
    """Entry exceeds ``ScanPolicy.max_text_bytes``; treat as coverage limitation."""


class FileDecodeError(FileReadError):
    """Entry could not be decoded as text; treat as coverage limitation."""


@runtime_checkable
class FileReader(Protocol):
    """Read-only text access to one snapshot.

    Contract:
    * paths are POSIX paths relative to the snapshot root (already stripped of
      the archive prefix) and must exist in ``FileInventory``;
    * the returned string is decoded with ``errors="replace"`` and normalised to
      ``\\n`` line endings;
    * implementations must be thread-safe for concurrent readers;
    * implementations must never escape the snapshot directory.
    """

    def read_text(self, path: str) -> str:
        """Return the decoded text.

        Raises:
            FileNotFoundInSnapshotError: unknown path.
            FileNotEligibleError: binary/excluded entry.
            FileTooLargeError: entry larger than the configured text limit.
            FileDecodeError: decoding failed irrecoverably.
        """
        ...


@runtime_checkable
class SnapshotAccess(Protocol):
    """Lifecycle boundary for snapshot workspaces (BE-02 implementation).

    ``release`` must be called by the orchestration layer in a ``finally`` block
    after all scanners and subprocesses have finished using the snapshot.
    """

    def reader_for(self, snapshot: RepositorySnapshot) -> FileReader: ...

    def release(self, snapshot: RepositorySnapshot) -> None: ...


__all__ = [
    "FileDecodeError",
    "FileNotEligibleError",
    "FileNotFoundInSnapshotError",
    "FileReadError",
    "FileReader",
    "FileTooLargeError",
    "SnapshotAccess",
]
