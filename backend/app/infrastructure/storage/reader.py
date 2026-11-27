"""Read-only text access confined to one snapshot workspace.

The reader only accepts paths that are present in the snapshot inventory and
re-verifies containment on every call, so a scanner can never use it to read
``/etc/passwd``, a sibling task's workspace, or a file outside the extracted
tree. File content is never logged.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from pathlib import Path

from app.domain.models.common import validate_posix_relative_path
from app.domain.models.snapshot import FileEntry
from app.domain.ports.files import (
    FileDecodeError,
    FileNotEligibleError,
    FileNotFoundInSnapshotError,
    FileTooLargeError,
)
from app.infrastructure.storage.text import DECODE_ERROR_PREFIX, decode_bytes


class SnapshotFileReader:
    """``FileReader`` implementation for one materialised snapshot."""

    __slots__ = ("_entries", "_max_text_bytes", "_released", "_root", "_root_resolved")

    def __init__(
        self,
        *,
        root: Path,
        entries: Mapping[str, FileEntry],
        max_text_bytes: int,
        released: threading.Event | None = None,
    ) -> None:
        self._root = Path(root)
        self._root_resolved = self._root.resolve()
        self._entries = entries
        self._max_text_bytes = max_text_bytes
        self._released = released

    def read_text(self, path: str) -> str:
        if self._released is not None and self._released.is_set():
            raise FileNotFoundInSnapshotError("snapshot has already been released")
        entry = self._lookup(path)
        if not entry.eligible or not entry.is_text:
            raise FileNotEligibleError(f"{entry.path} is not eligible for text reading")
        if entry.size_bytes > self._max_text_bytes and not entry.truncated:
            raise FileTooLargeError(
                f"{entry.path} exceeds the {self._max_text_bytes} byte text limit"
            )
        if entry.read_error is not None and entry.read_error.startswith(DECODE_ERROR_PREFIX):
            # The index already determined that the bytes do not match the
            # detected encoding; scanning mojibake would produce false findings.
            raise FileDecodeError(f"{entry.path} could not be decoded as text")

        target = self._resolve(entry.path)
        try:
            with target.open("rb") as handle:
                # Bounded read: never pull more than the configured text budget.
                data = handle.read(self._max_text_bytes)
        except FileNotFoundError as exc:
            raise FileNotFoundInSnapshotError(f"{entry.path} is missing from the snapshot") from exc
        except OSError as exc:
            raise FileDecodeError(f"{entry.path} could not be read ({type(exc).__name__})") from exc
        return decode_bytes(data, entry.encoding)

    # -- internals -------------------------------------------------------
    def _lookup(self, path: str) -> FileEntry:
        if not isinstance(path, str) or not path:
            raise FileNotFoundInSnapshotError("path must be a non-empty string")
        try:
            validate_posix_relative_path(path)
        except ValueError as exc:
            raise FileNotFoundInSnapshotError(f"{path!r} is not a valid snapshot path") from exc
        entry = self._entries.get(path)
        if entry is None:
            raise FileNotFoundInSnapshotError(f"{path} is not part of the snapshot inventory")
        return entry

    def _resolve(self, path: str) -> Path:
        candidate = self._root.joinpath(*path.split("/"))
        if candidate.is_symlink():
            raise FileNotEligibleError(f"{path} is a symbolic link")
        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:  # pragma: no cover - defensive
            raise FileNotFoundInSnapshotError(f"{path} cannot be resolved") from exc
        if not resolved.is_relative_to(self._root_resolved):
            raise FileNotFoundInSnapshotError(f"{path} escapes the snapshot directory")
        return resolved


__all__ = ["SnapshotFileReader"]
