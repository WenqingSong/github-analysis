"""Validating reader for repository ZIP archives.

``zipfile.extractall`` is never used: every member is validated (path shape,
link/special-file type, declared size, compression ratio, duplicates and
conflicts) before a single byte is written, and the extracted bytes are counted
again while streaming so a lying central directory cannot exceed the budget.

A member that fails validation aborts the whole snapshot with
``UNSAFE_ARCHIVE`` — hostile entries are never silently dropped, because a
"successful" report built from a partially extracted repository would hide the
attack.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import zipfile
import zlib
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Final

from app.core.errors import AppError, ErrorCode
from app.core.limits import MAX_PATH_LENGTH
from app.domain.models.common import validate_posix_relative_path
from app.domain.models.scanning import ScanPolicy
from app.infrastructure.storage.text import SNIFF_BYTES

_CHUNK_SIZE: Final[int] = 64 * 1024
_CANCEL_CHECK_BYTES: Final[int] = 1024 * 1024

#: Only entries at least this large are checked for a suspicious ratio; small
#: highly repetitive files (minified bundles, generated JSON) are normal.
RATIO_CHECK_MIN_BYTES: Final[int] = 8 * 1024 * 1024
#: A file compressing better than this is an archive bomb.
MAX_COMPRESSION_RATIO: Final[int] = 600
#: Same idea for the archive as a whole.
TOTAL_RATIO_MIN_BYTES: Final[int] = 32 * 1024 * 1024
MAX_TOTAL_RATIO: Final[int] = 200
#: ``RepositorySnapshot.root_prefix`` is limited to 512 characters.
MAX_ROOT_PREFIX_LENGTH: Final[int] = 512

_ALLOWED_COMPRESSION: Final[frozenset[int]] = frozenset(
    {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA}
)
_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")


def unsafe_archive(reason: str, **details: str | int | bool) -> AppError:
    """Build a failed-safety error with a machine readable reason."""
    return AppError(
        ErrorCode.UNSAFE_ARCHIVE,
        "Repository archive failed safety validation",
        details={"reason": reason, **details},
    )


def _too_large(reason: str, **details: str | int | bool) -> AppError:
    return AppError(
        ErrorCode.REPOSITORY_TOO_LARGE,
        "Repository archive exceeds the configured limits",
        details={"reason": reason, **details},
    )


@dataclass(frozen=True, slots=True)
class ArchiveMember:
    """One validated regular file inside the archive."""

    path: str
    info: zipfile.ZipInfo
    declared_size: int


@dataclass(frozen=True, slots=True)
class ArchivePlan:
    """Validated archive content, ready to be extracted."""

    root_prefix: str
    members: tuple[ArchiveMember, ...]
    declared_total_bytes: int


@dataclass(frozen=True, slots=True)
class ExtractedFile:
    """File written to a snapshot workspace, with its cheap metadata."""

    path: str
    size_bytes: int
    content_hash: str
    head: bytes


def _normalize_member_path(name: str) -> tuple[str, bool]:
    """Return ``(posix_relative_path, is_directory)`` or raise ``UNSAFE_ARCHIVE``."""
    if not name:
        raise unsafe_archive("empty_member_name")
    if "\x00" in name or any(ord(char) < 32 for char in name) or "\x7f" in name:
        raise unsafe_archive("control_characters")
    if "\\" in name:
        raise unsafe_archive("backslash_separator")
    if name.startswith("/"):
        raise unsafe_archive("absolute_path")
    if _WINDOWS_DRIVE_RE.match(name):
        raise unsafe_archive("windows_drive_path")
    if len(name) > MAX_PATH_LENGTH + 1:
        raise unsafe_archive("path_too_long")

    is_directory = name.endswith("/")
    trimmed = name[:-1] if is_directory else name
    if not trimmed:
        raise unsafe_archive("empty_member_name")
    segments = trimmed.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise unsafe_archive("path_traversal")
    try:
        validated = validate_posix_relative_path(trimmed)
    except ValueError as exc:
        raise unsafe_archive("invalid_path") from exc
    return validated, is_directory


class SafeArchiveReader:
    """Two-phase (validate, then extract) archive handling."""

    def __init__(self, policy: ScanPolicy) -> None:
        self._policy = policy

    # -- phase 1 ---------------------------------------------------------
    def validate(self, archive: zipfile.ZipFile, *, archive_size_bytes: int) -> ArchivePlan:
        infos = archive.infolist()
        if len(infos) > self._policy.max_files * 2 + 1000:
            raise _too_large("archive_entry_count", limit=self._policy.max_files * 2 + 1000)

        file_paths: list[str] = []
        directory_paths: set[str] = set()
        pending: list[tuple[str, zipfile.ZipInfo, int]] = []
        declared_total = 0

        for info in infos:
            path, is_directory = _normalize_member_path(info.filename)
            if is_directory or info.is_dir():
                directory_paths.add(path)
                continue

            self._check_member_type(info)
            declared = info.file_size
            if declared < 0:  # pragma: no cover - zipfile guarantees non-negative
                raise unsafe_archive("negative_declared_size")
            self._check_ratio(info, declared)
            declared_total += declared
            if declared_total > self._policy.max_extracted_bytes:
                raise _too_large("declared_extracted_size", limit=self._policy.max_extracted_bytes)
            file_paths.append(path)
            pending.append((path, info, declared))
            if len(file_paths) > self._policy.max_files:
                raise _too_large("file_count", limit=self._policy.max_files)

        if not file_paths:
            return ArchivePlan(root_prefix="", members=(), declared_total_bytes=0)

        if (
            archive_size_bytes > 0
            and declared_total >= TOTAL_RATIO_MIN_BYTES
            and declared_total > archive_size_bytes * MAX_TOTAL_RATIO
        ):
            raise unsafe_archive("suspicious_total_compression_ratio")

        root_prefix, stripped = self._strip_root(file_paths)
        self._check_collisions(stripped, directory_paths, root_prefix)

        members = tuple(
            ArchiveMember(
                path=stripped[index], info=pending[index][1], declared_size=pending[index][2]
            )
            for index in range(len(stripped))
        )
        return ArchivePlan(
            root_prefix=root_prefix,
            members=members,
            declared_total_bytes=declared_total,
        )

    def _check_member_type(self, info: zipfile.ZipInfo) -> None:
        if info.flag_bits & 0x1:
            raise unsafe_archive("encrypted_member")
        if info.compress_type not in _ALLOWED_COMPRESSION:
            raise unsafe_archive("unsupported_compression")
        mode = info.external_attr >> 16
        if not mode:
            return
        file_type = stat.S_IFMT(mode)
        if file_type == stat.S_IFLNK:
            raise unsafe_archive("symlink_member")
        if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise unsafe_archive("special_file_member")

    def _check_ratio(self, info: zipfile.ZipInfo, declared: int) -> None:
        if declared < RATIO_CHECK_MIN_BYTES or info.compress_size <= 0:
            return
        if declared / info.compress_size > MAX_COMPRESSION_RATIO:
            raise unsafe_archive("suspicious_compression_ratio")

    @staticmethod
    def _strip_root(file_paths: Sequence[str]) -> tuple[str, list[str]]:
        first_segments = {path.split("/", 1)[0] for path in file_paths}
        nested = all("/" in path for path in file_paths)
        if len(first_segments) == 1 and nested:
            root = next(iter(first_segments))
            if len(root) > MAX_ROOT_PREFIX_LENGTH:
                # ``RepositorySnapshot.root_prefix`` is bounded; reject instead
                # of letting a domain validation error escape as a 500.
                raise unsafe_archive("root_prefix_too_long", length=len(root))
            return f"{root}/", [path.split("/", 1)[1] for path in file_paths]
        if len(first_segments) == len(file_paths) and not nested:
            # Flat archive without a top-level directory.
            return "", list(file_paths)
        raise unsafe_archive("multiple_archive_roots")

    @staticmethod
    def _check_collisions(
        paths: Sequence[str],
        directory_paths: set[str],
        root_prefix: str,
    ) -> None:
        """Reject duplicate files and file/directory clashes.

        Explicit directory entries are normal in GitHub archives (``src/`` next
        to ``src/app.py``), so an ancestor that is a *declared directory* is
        benign. Only a file path that is also declared as a directory, or a file
        path that is the parent of another file, makes the archive ambiguous.
        """
        prefix = root_prefix.rstrip("/")
        declared_dirs = {
            path[len(prefix) + 1 :] if prefix and path.startswith(f"{prefix}/") else path
            for path in directory_paths
        }
        seen: set[str] = set()
        implied_dirs: set[str] = set()
        for path in paths:
            if path in seen:
                raise unsafe_archive("duplicate_path")
            seen.add(path)
            segments = path.split("/")
            for index in range(1, len(segments)):
                implied_dirs.add("/".join(segments[:index]))
        # Order independent: a path that is both a file and a directory (declared
        # or implied by a nested file) makes the archive ambiguous.
        if seen & (implied_dirs | declared_dirs):
            raise unsafe_archive("path_conflict")

    # -- phase 2 ---------------------------------------------------------
    def extract(
        self,
        archive: zipfile.ZipFile,
        plan: ArchivePlan,
        destination: os.PathLike[str] | str,
        *,
        cancel: Callable[[], None] | None = None,
    ) -> tuple[ExtractedFile, ...]:
        root = os.path.realpath(os.fspath(destination))
        if not os.path.isdir(root):
            raise RuntimeError("snapshot destination directory does not exist")

        extracted: list[ExtractedFile] = []
        total = 0
        for member in plan.members:
            if cancel is not None:
                cancel()
            target = os.path.join(root, *member.path.split("/"))
            parent = os.path.dirname(target)
            os.makedirs(parent, mode=0o700, exist_ok=True)
            inside_root = parent == root or parent.startswith(root + os.sep)
            if os.path.realpath(parent) != parent or not inside_root:
                raise unsafe_archive("path_escapes_root")

            written, digest, head = self._write_member(archive, member, target, cancel=cancel)
            total += written
            if total > self._policy.max_extracted_bytes:
                raise _too_large("extracted_size", limit=self._policy.max_extracted_bytes)
            extracted.append(
                ExtractedFile(
                    path=member.path,
                    size_bytes=written,
                    content_hash=digest,
                    head=head,
                )
            )
        return tuple(extracted)

    def _write_member(
        self,
        archive: zipfile.ZipFile,
        member: ArchiveMember,
        target: str,
        *,
        cancel: Callable[[], None] | None,
    ) -> tuple[int, str, bytes]:
        digest = hashlib.sha256()
        head = bytearray()
        written = 0
        since_check = 0
        try:
            source = archive.open(member.info, "r")
        except (NotImplementedError, RuntimeError) as exc:
            raise unsafe_archive("unreadable_member") from exc

        with source:
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    while True:
                        try:
                            chunk = source.read(_CHUNK_SIZE)
                        except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
                            # Corrupted/truncated member: the archive as a whole is
                            # unusable, so the snapshot never becomes available.
                            raise AppError(
                                ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
                                "Repository archive is corrupt or truncated",
                                details={
                                    "reason": "corrupt_archive",
                                    "path_length": len(member.path),
                                },
                            ) from exc
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > member.declared_size:
                            raise unsafe_archive("declared_size_mismatch")
                        if written > self._policy.max_extracted_bytes:
                            raise _too_large(
                                "extracted_size", limit=self._policy.max_extracted_bytes
                            )
                        if len(head) < SNIFF_BYTES:
                            head.extend(chunk[: SNIFF_BYTES - len(head)])
                        digest.update(chunk)
                        handle.write(chunk)
                        since_check += len(chunk)
                        if cancel is not None and since_check >= _CANCEL_CHECK_BYTES:
                            since_check = 0
                            cancel()
            except BaseException:
                # Never leave a partially written file behind.
                with suppress(OSError):
                    os.unlink(target)
                raise

        if written != member.declared_size:
            raise unsafe_archive("declared_size_mismatch")
        return written, digest.hexdigest(), bytes(head)


__all__ = [
    "ArchiveMember",
    "ArchivePlan",
    "ExtractedFile",
    "SafeArchiveReader",
    "unsafe_archive",
]
