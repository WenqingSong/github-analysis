"""File inventory: text/binary detection, exclusions, coverage semantics (spec §5.5)."""

from __future__ import annotations

import codecs
import hashlib
from pathlib import Path

import pytest

from app.core.clock import SystemClock
from app.core.config import Settings
from app.domain.enums import ExcludedReason
from app.infrastructure.storage.archive import ExtractedFile
from app.infrastructure.storage.inventory import InventoryBuilder, path_is_excluded
from app.infrastructure.storage.snapshot import SnapshotManager
from app.infrastructure.storage.text import DECODE_ERROR_PREFIX
from tests.factories.builders import COMMIT_SHA, make_scan_policy
from tests.fixtures.github.archives import build_zip
from tests.fixtures.github.snapshots import materialize


def _inventory(manager: SnapshotManager, payload: bytes):
    snapshot = materialize(manager, payload)
    return snapshot, manager.inventory_for(snapshot)


def test_text_and_binary_are_detected_from_content(manager: SnapshotManager) -> None:
    payload = build_zip(
        {
            "README.md": "# Demo\n",
            "app.py": "print('x')\n",
            "logo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 32,
            "blob": b"\x00\x01\x02\x03binary",
        }
    )
    snapshot, inventory = _inventory(manager, payload)
    try:
        entries = inventory.by_path()
        readme = entries["README.md"]
        assert readme.is_text is True
        assert readme.eligible is True
        assert readme.encoding == "utf-8"
        assert readme.line_count == 1
        assert readme.truncated is False

        logo = entries["logo.png"]
        assert logo.is_text is False
        assert logo.eligible is False
        assert logo.excluded_reason is ExcludedReason.BINARY
        assert logo.encoding is None
        assert logo.line_count is None

        assert entries["blob"].excluded_reason is ExcludedReason.BINARY
    finally:
        manager.release(snapshot)


def test_bom_and_utf16_encodings_are_recognised(manager: SnapshotManager) -> None:
    payload = build_zip(
        {
            "bom.md": codecs.BOM_UTF8 + b"# Title\n",
            "utf16.md": "# Title\n".encode("utf-16"),
            "utf16le.md": "# Title\n".encode("utf-16-le"),
        }
    )
    snapshot, inventory = _inventory(manager, payload)
    try:
        entries = inventory.by_path()
        assert entries["bom.md"].encoding == "utf-8-sig"
        assert entries["utf16.md"].encoding == "utf-16"
        assert entries["utf16le.md"].encoding == "utf-16-le"
        assert all(entry.is_text and entry.eligible for entry in entries.values())
        reader = manager.reader_for(snapshot)
        assert reader.read_text("bom.md") == "# Title\n"
        assert reader.read_text("utf16.md") == "# Title\n"
        assert reader.read_text("utf16le.md") == "# Title\n"
    finally:
        manager.release(snapshot)


def test_extensionless_hidden_and_config_files_are_indexed(manager: SnapshotManager) -> None:
    payload = build_zip(
        {
            "Dockerfile": "FROM python:3.12-slim\n",
            "Makefile": "all:\n\techo hi\n",
            "LICENSE": "MIT License\n",
            "script": "#!/bin/sh\necho hi\n",
            ".env": "APP_ENV=development\n",
            ".env.local": "APP_ENV=local\n",
            ".github/workflows/ci.yml": "name: ci\n",
            ".gitignore": "*.pyc\n",
            "poetry.lock": "package = []\n",
            "yarn.lock": "yarn lockfile\n",
        }
    )
    snapshot, inventory = _inventory(manager, payload)
    try:
        entries = inventory.by_path()
        assert len(entries) == 10
        for name, entry in entries.items():
            assert entry.is_text is True, name
            assert entry.eligible is True, name
        assert entries[".env"].encoding == "utf-8"
        assert entries["Dockerfile"].extension == ""
    finally:
        manager.release(snapshot)


def test_excluded_patterns_are_indexed_but_not_eligible(manager: SnapshotManager) -> None:
    payload = build_zip({"node_modules/pkg/index.js": "module.exports = {}\n", "app.js": "x\n"})
    snapshot, inventory = _inventory(manager, payload)
    try:
        entry = inventory.by_path()["node_modules/pkg/index.js"]
        assert entry.eligible is False
        assert entry.excluded_reason is ExcludedReason.EXCLUDED_PATTERN
        assert inventory.by_path()["app.js"].eligible is True
        # Excluded files are still part of the complete index.
        assert inventory.total_files == 2
        assert inventory.excluded_files == 1
    finally:
        manager.release(snapshot)


def test_oversized_file_is_excluded_as_too_large(settings: Settings) -> None:
    policy = make_scan_policy(
        max_archive_bytes=64 * 1024,
        max_extracted_bytes=64 * 1024,
        max_file_bytes=100,
        max_text_bytes=100,
    )
    manager = SnapshotManager(settings, policy=policy)
    payload = build_zip({"big.txt": "a" * 500, "small.txt": "fine\n"})

    snapshot = materialize(manager, payload)
    try:
        entries = manager.inventory_for(snapshot).by_path()
        assert entries["big.txt"].eligible is False
        assert entries["big.txt"].excluded_reason is ExcludedReason.TOO_LARGE
        assert entries["big.txt"].truncated is False
        assert entries["small.txt"].eligible is True
    finally:
        manager.release(snapshot)


def test_text_over_the_text_limit_is_truncated_but_eligible(settings: Settings) -> None:
    policy = make_scan_policy(
        max_archive_bytes=64 * 1024,
        max_extracted_bytes=64 * 1024,
        max_file_bytes=1000,
        max_text_bytes=16,
    )
    manager = SnapshotManager(settings, policy=policy)
    payload = build_zip({"long.txt": "a" * 100})

    snapshot = materialize(manager, payload)
    try:
        entry = manager.inventory_for(snapshot).by_path()["long.txt"]
        assert entry.eligible is True
        assert entry.truncated is True
        assert entry.line_count is None
        assert manager.reader_for(snapshot).read_text("long.txt") == "a" * 16
    finally:
        manager.release(snapshot)


def test_inventory_byte_accounting_matches_model_invariants(manager: SnapshotManager) -> None:
    payload = build_zip(
        {
            "README.md": "# Demo\n",
            "src/app.py": "print('hi')\n",
            "logo.png": b"\x89PNG\r\n\x1a\n\x00" * 4,
            "node_modules/x.js": "x\n",
        }
    )
    snapshot, inventory = _inventory(manager, payload)
    try:
        assert inventory.total_files == 4
        assert inventory.total_files == inventory.eligible_files + inventory.excluded_files
        assert inventory.total_size_bytes == sum(entry.size_bytes for entry in inventory.files)
        assert inventory.text_size_bytes == sum(
            entry.size_bytes for entry in inventory.files if entry.is_text
        )
        assert inventory.commit_sha == COMMIT_SHA
        assert inventory.built_at.tzinfo is not None
    finally:
        manager.release(snapshot)


def test_inventory_enables_coverage_accounting(manager: SnapshotManager) -> None:
    """Every file lands in exactly one bucket a scanner can account for."""
    payload = build_zip(
        {
            "README.md": "# Demo\n",
            "src/app.py": "print('x')\n",
            "assets/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00",
            "node_modules/x.js": "x\n",
            "mixed.txt": b"# t\n" + b"a" * 9000 + b"\xff",
        }
    )
    snapshot, inventory = _inventory(manager, payload)
    try:
        assert inventory.total_files == 5
        assert inventory.total_files == inventory.eligible_files + inventory.excluded_files

        readable = [
            entry for entry in inventory.files if entry.eligible and not entry.has_read_error
        ]
        decode_failures = [entry for entry in inventory.files if entry.has_read_error]
        excluded = [entry for entry in inventory.files if not entry.eligible]

        assert [entry.path for entry in readable] == ["README.md", "src/app.py"]
        assert [entry.path for entry in decode_failures] == ["mixed.txt"]
        assert {entry.excluded_reason for entry in excluded} == {
            ExcludedReason.BINARY,
            ExcludedReason.EXCLUDED_PATTERN,
        }
        # A scanner never has to guess: every file is readable or has a
        # documented reason to be skipped.
        assert len(readable) + len(decode_failures) + len(excluded) == inventory.total_files

        reader = manager.reader_for(snapshot)
        for entry in readable:
            assert isinstance(reader.read_text(entry.path), str)
    finally:
        manager.release(snapshot)


def test_content_hash_is_sha256_of_the_file(manager: SnapshotManager) -> None:
    payload = build_zip({"README.md": "# Demo\n"})
    snapshot, inventory = _inventory(manager, payload)
    try:
        entry = inventory.by_path()["README.md"]
        assert entry.content_hash == hashlib.sha256(b"# Demo\n").hexdigest()
    finally:
        manager.release(snapshot)


def test_line_counts_handle_crlf_and_missing_trailing_newline(manager: SnapshotManager) -> None:
    payload = build_zip(
        {
            "crlf.txt": "a\r\nb\r\n",
            "no_newline.txt": "abc",
            "empty.txt": "",
            "cr_only.txt": "a\rb",
        }
    )
    snapshot, inventory = _inventory(manager, payload)
    try:
        entries = inventory.by_path()
        assert entries["crlf.txt"].line_count == 2
        assert entries["no_newline.txt"].line_count == 1
        assert entries["empty.txt"].line_count == 0
        assert entries["cr_only.txt"].line_count == 2
    finally:
        manager.release(snapshot)


def test_latin1_text_is_still_scannable(manager: SnapshotManager) -> None:
    payload = build_zip({"cafe.txt": b"caf\xe9 au lait\n"})
    snapshot, inventory = _inventory(manager, payload)
    try:
        entry = inventory.by_path()["cafe.txt"]
        assert entry.is_text is True
        assert entry.eligible is True
        assert entry.encoding == "latin-1"
        assert manager.reader_for(snapshot).read_text("cafe.txt") == "café au lait\n"
    finally:
        manager.release(snapshot)


def test_undecodable_text_is_indexed_with_a_decode_error(manager: SnapshotManager) -> None:
    """Bytes beyond the sniff window can break the detected encoding."""
    payload = build_zip({"mixed.txt": b"# title\n" + b"a" * 9000 + b"\xff\xfe\n"})
    snapshot, inventory = _inventory(manager, payload)
    try:
        entry = inventory.by_path()["mixed.txt"]
        assert entry.is_text is True
        # Still eligible: the scanner layer must account for it as unscanned
        # instead of silently dropping it from the coverage denominator.
        assert entry.eligible is True
        assert entry.encoding == "utf-8"
        assert entry.read_error is not None
        assert entry.read_error.startswith(DECODE_ERROR_PREFIX)
        assert entry.line_count is None
        assert len(entry.read_error) <= 200
    finally:
        manager.release(snapshot)


def test_unreadable_file_is_indexed_with_a_read_error(tmp_path: Path, settings: Settings) -> None:
    policy = make_scan_policy()
    builder = InventoryBuilder(policy, SystemClock())
    missing = ExtractedFile(
        path="missing.txt",
        size_bytes=12,
        content_hash="a" * 64,
        head=b"hello world\n",
    )

    inventory = builder.build(
        commit_sha=COMMIT_SHA,
        root_prefix="",
        files=(missing,),
        root=tmp_path,
    )

    entry = inventory.files[0]
    assert entry.eligible is False
    assert entry.excluded_reason is ExcludedReason.UNSUPPORTED
    assert entry.read_error is not None
    assert len(entry.read_error) <= 200
    assert entry.size_bytes == 12


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("node_modules/react/index.js", True),
        ("packages/app/node_modules/x/y.js", True),
        ("src/node_modules_notes.md", False),
        ("build/out.bin", True),
        ("src/build.py", False),
        ("__pycache__/x.pyc", True),
    ],
)
def test_directory_patterns_match_components_not_substrings(path: str, expected: bool) -> None:
    patterns = ("node_modules/", "build/", "__pycache__/")

    assert path_is_excluded(path, patterns) is expected


def test_glob_patterns_match_basenames() -> None:
    assert path_is_excluded("logs/app.log", ("*.log",)) is True
    assert path_is_excluded("logs/app.log", ("*.tmp",)) is False
