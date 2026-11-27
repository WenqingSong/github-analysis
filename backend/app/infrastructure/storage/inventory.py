"""Complete file index for one snapshot.

The inventory is the only thing scanners see besides the :class:`FileReader`:
it keeps every extracted file — binary, excluded, oversized or undecodable —
with an explicit marker, so coverage accounting never silently loses entries.
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Final

from app.core.limits import (
    BINARY_EXTENSIONS,
    TEXT_EXTENSIONS,
    TEXT_FILENAMES,
)
from app.domain.enums import ExcludedReason
from app.domain.models.scanning import ScanPolicy
from app.domain.models.snapshot import FileEntry, FileInventory
from app.domain.ports.support import Clock
from app.infrastructure.storage.archive import ExtractedFile
from app.infrastructure.storage.text import (
    TextDetection,
    check_decodable,
    count_lines,
    decode_bytes,
    detect_text,
)

#: Basenames that are text regardless of their (missing) extension.
_TEXT_NAME_PREFIXES: Final[tuple[str, ...]] = (
    "dockerfile",
    "makefile",
    "gemfile",
    "rakefile",
    "jenkinsfile",
    "procfile",
    "readme",
    "license",
    "licence",
    "changelog",
    "contributing",
    "codeowners",
    "notice",
)
_TEXT_NAME_STARTSWITH: Final[tuple[str, ...]] = (
    ".env",
    ".gitignore",
    ".gitattributes",
    ".dockerignore",
    ".editorconfig",
    ".npmrc",
    ".nvmrc",
    ".prettierrc",
    ".eslintrc",
    ".babelrc",
    ".flake8",
    ".pylintrc",
    ".python-version",
    ".tool-versions",
)
_MAX_EXTENSION_LENGTH: Final[int] = 32
_MAX_READ_ERROR_LENGTH: Final[int] = 200


def file_extension(path: str) -> str:
    """Lower-case suffix (including the dot) or ``""`` for extension-less files."""
    basename = posixpath.basename(path)
    suffix = posixpath.splitext(basename)[1].lower()
    if not suffix or len(suffix) > _MAX_EXTENSION_LENGTH:
        return ""
    return suffix


def name_is_binary(path: str) -> bool:
    basename = posixpath.basename(path).lower()
    if file_extension(path) in BINARY_EXTENSIONS:
        return True
    return basename in {".ds_store"} or basename.startswith(".ds_store")


def name_is_text(path: str) -> bool:
    """Filename based hint; ``False`` means "unknown", not "binary"."""
    basename = posixpath.basename(path).lower()
    if file_extension(path) in TEXT_EXTENSIONS:
        return True
    if basename in TEXT_FILENAMES:
        return True
    if basename.startswith(_TEXT_NAME_STARTSWITH):
        return True
    return any(basename.startswith(prefix) for prefix in _TEXT_NAME_PREFIXES)


#: ``bin`` directly below ``src`` is Rust source, not build output: the Rust
#: convention keeps binary targets in ``src/bin/*.rs``, so the generic ``bin/``
#: exclusion would silently hide ordinary source files (BE-AUD-010 / DR-5).
_SOURCE_BIN_DIRECTORY: Final[str] = "bin"
_SOURCE_BIN_PARENT: Final[str] = "src"


def _directory_is_excluded(directories: Sequence[str], directory: str) -> bool:
    """True when ``directory`` appears as a component that is build output."""
    for index, segment in enumerate(directories):
        if segment != directory:
            continue
        if (
            directory == _SOURCE_BIN_DIRECTORY
            and index > 0
            and directories[index - 1] == _SOURCE_BIN_PARENT
        ):
            continue
        return True
    return False


def path_is_excluded(path: str, patterns: Sequence[str]) -> bool:
    """Match ``policy.excluded_patterns`` against a POSIX relative path.

    ``dir/`` patterns match any directory component, other patterns match the
    full path or the basename (``*.log``). A ``bin`` component whose parent is
    ``src`` is exempt: ``src/bin/`` holds Rust source, not build output.
    """
    lowered = path.lower()
    segments = lowered.split("/")
    basename = segments[-1]
    directories = segments[:-1]
    for raw in patterns:
        pattern = raw.strip().lower()
        if not pattern:
            continue
        if pattern.endswith("/"):
            directory = pattern.rstrip("/")
            if directory and _directory_is_excluded(directories, directory):
                return True
            continue
        if fnmatchcase(lowered, pattern) or fnmatchcase(basename, pattern):
            return True
    return False


class InventoryBuilder:
    """Turn extracted files into a frozen :class:`FileInventory`."""

    def __init__(self, policy: ScanPolicy, clock: Clock) -> None:
        self._policy = policy
        self._clock = clock

    def build(
        self,
        *,
        commit_sha: str,
        root_prefix: str,
        files: Sequence[ExtractedFile],
        root: Path,
    ) -> FileInventory:
        entries = tuple(self._entry(item, root) for item in files)
        return FileInventory.build(
            commit_sha=commit_sha,
            files=entries,
            built_at=self._clock.now(),
            root_prefix=root_prefix,
        )

    # -- per-file classification -----------------------------------------
    def _entry(self, item: ExtractedFile, root: Path) -> FileEntry:
        extension = file_extension(item.path)
        common = {
            "path": item.path,
            "size_bytes": item.size_bytes,
            "extension": extension,
            "content_hash": item.content_hash,
        }

        if name_is_binary(item.path):
            return FileEntry(
                **common, is_text=False, eligible=False, excluded_reason=ExcludedReason.BINARY
            )

        detection = detect_text(item.head)
        if not detection.is_text:
            return FileEntry(
                **common, is_text=False, eligible=False, excluded_reason=ExcludedReason.BINARY
            )

        if path_is_excluded(item.path, self._policy.excluded_patterns):
            return FileEntry(
                **common,
                is_text=True,
                eligible=False,
                excluded_reason=ExcludedReason.EXCLUDED_PATTERN,
            )

        if item.size_bytes > self._policy.max_file_bytes:
            return FileEntry(
                **common,
                is_text=True,
                eligible=False,
                excluded_reason=ExcludedReason.TOO_LARGE,
            )

        return self._text_entry(item, root, common, detection)

    def _text_entry(
        self,
        item: ExtractedFile,
        root: Path,
        common: dict[str, object],
        detection: TextDetection,
    ) -> FileEntry:
        truncated = item.size_bytes > self._policy.max_text_bytes
        try:
            data = self._read_bytes(root, item.path)
        except OSError as exc:
            return FileEntry(
                **common,  # type: ignore[arg-type]
                is_text=True,
                eligible=False,
                excluded_reason=ExcludedReason.UNSUPPORTED,
                read_error=_short_error(exc),
            )

        decode_error = check_decodable(data, detection.encoding, truncated=truncated)
        if decode_error is not None:
            # Text-ish file whose bytes do not match the detected encoding. It
            # stays eligible so the reader reports ``FileDecodeError`` and the
            # scanning layer accounts for it as an unscanned file, never as a
            # silently skipped one.
            return FileEntry(
                **common,  # type: ignore[arg-type]
                is_text=True,
                encoding=detection.encoding,
                eligible=True,
                truncated=truncated,
                read_error=decode_error,
            )

        text = "" if truncated else decode_bytes(data, detection.encoding)
        return FileEntry(
            **common,  # type: ignore[arg-type]
            is_text=True,
            encoding=detection.encoding,
            line_count=None if truncated else count_lines(text),
            eligible=True,
            truncated=truncated,
        )

    def _read_bytes(self, root: Path, path: str) -> bytes:
        target = root.joinpath(*path.split("/"))
        with target.open("rb") as handle:
            return handle.read(self._policy.max_text_bytes)


def _short_error(exc: BaseException) -> str:
    message = f"{type(exc).__name__}: {exc}"
    return message[:_MAX_READ_ERROR_LENGTH]


__all__ = [
    "InventoryBuilder",
    "file_extension",
    "name_is_binary",
    "name_is_text",
    "path_is_excluded",
]
