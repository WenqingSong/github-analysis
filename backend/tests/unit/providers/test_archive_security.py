"""Archive safety: traversal, links, bombs, duplicates, size accounting (spec §5.4)."""

from __future__ import annotations

import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.infrastructure.storage.archive import SafeArchiveReader
from app.infrastructure.storage.policy import scan_policy_from_settings
from app.infrastructure.storage.snapshot import (
    SnapshotAbortedError,
    SnapshotManager,
    SnapshotWorkspace,
)
from tests.factories.builders import make_commit, make_repository_ref, make_scan_policy
from tests.fixtures.github.archives import (
    DEFAULT_ROOT,
    build_zip,
    control_name_zip,
    corrupt_member_zip,
    duplicate_zip,
    encrypted_flag_zip,
    nul_name_zip,
    raw_zip,
    special_file_zip,
    symlink_zip,
)
from tests.fixtures.github.snapshots import materialize, snapshot_paths, store_archive


def _assert_clean(manager: SnapshotManager, workspace: SnapshotWorkspace | None = None) -> None:
    if workspace is not None:
        assert not workspace.root.exists()
        assert not workspace.tmp_dir.exists()
    assert snapshot_paths(manager) == []


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------
def test_valid_archive_is_extracted_and_indexed(manager: SnapshotManager) -> None:
    payload = build_zip(
        {
            "README.md": "# Demo\n",
            "src/app.py": "print('hi')\n",
            "assets/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00",
        }
    )

    snapshot = materialize(manager, payload)

    try:
        assert snapshot.root_prefix == f"{DEFAULT_ROOT}/"
        assert snapshot.file_count == 3
        assert snapshot.archive_size_bytes == len(payload)
        assert snapshot.extracted_size_bytes > 0
        assert snapshot.expires_at is None
        assert snapshot.commit.sha == make_commit().sha
        inventory = manager.inventory_for(snapshot)
        assert inventory.total_files == 3
        assert inventory.root_prefix == snapshot.root_prefix
        assert snapshot.extracted_size_bytes == inventory.total_size_bytes
        assert (manager.work_dir / snapshot.snapshot_ref).is_dir()
        # The archive itself must never survive extraction.
        assert list(manager.work_dir.rglob("archive.zip")) == []
    finally:
        manager.release(snapshot)


def test_unicode_paths_are_supported(manager: SnapshotManager) -> None:
    payload = build_zip({"文档/说明.md": "# 中文说明\n", "src/ünïcode.py": "x = 1\n"})

    snapshot = materialize(manager, payload)

    try:
        inventory = manager.inventory_for(snapshot)
        assert "文档/说明.md" in inventory.paths
        assert "src/ünïcode.py" in inventory.paths
        assert manager.reader_for(snapshot).read_text("文档/说明.md") == "# 中文说明\n"
    finally:
        manager.release(snapshot)


def test_nul_in_member_name_cannot_inject_a_path(manager: SnapshotManager) -> None:
    # zipfile truncates member names at the first NUL, so the tail can never
    # reach the filesystem; the surviving prefix is then indexed normally.
    snapshot = materialize(manager, nul_name_zip())

    try:
        assert manager.inventory_for(snapshot).paths == ("a",)
    finally:
        manager.release(snapshot)


def test_flat_archive_without_root_directory_is_supported(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"README.md": "# Demo\n"}, root=None))

    try:
        assert snapshot.root_prefix == ""
        assert manager.inventory_for(snapshot).paths == ("README.md",)
    finally:
        manager.release(snapshot)


def test_directory_entries_are_not_indexed_but_are_validated(manager: SnapshotManager) -> None:
    payload = build_zip({"src/app.py": "x = 1\n"}, directories=("src", "empty-dir"))

    snapshot = materialize(manager, payload)

    try:
        assert manager.inventory_for(snapshot).paths == ("src/app.py",)
        assert snapshot.file_count == 1
    finally:
        manager.release(snapshot)


# ---------------------------------------------------------------------------
# Hostile archives: every case must fail loudly and leave nothing behind
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (raw_zip([("../evil.txt", b"x")]), "path_traversal"),
        (raw_zip([(f"{DEFAULT_ROOT}/../../evil.txt", b"x")]), "path_traversal"),
        (raw_zip([("/etc/passwd", b"root:x:0:0")]), "absolute_path"),
        (raw_zip([("C:/Windows/System32/x.txt", b"x")]), "windows_drive_path"),
        (raw_zip([(f"{DEFAULT_ROOT}\\evil.txt", b"x")]), "backslash_separator"),
        (control_name_zip(), "control_characters"),
        (symlink_zip(), "symlink_member"),
        (special_file_zip(), "special_file_member"),
        (duplicate_zip(), "duplicate_path"),
        (raw_zip([(f"{DEFAULT_ROOT}/a", b"1"), (f"{DEFAULT_ROOT}/a/b", b"2")]), "path_conflict"),
        (raw_zip([("one/a.txt", b"1"), ("two/b.txt", b"2")]), "multiple_archive_roots"),
        (encrypted_flag_zip(), "encrypted_member"),
    ],
)
def test_hostile_archives_are_rejected(
    manager: SnapshotManager, payload: bytes, reason: str
) -> None:
    with pytest.raises(AppError) as error:
        materialize(manager, payload)

    assert error.value.code is ErrorCode.UNSAFE_ARCHIVE
    assert error.value.details["reason"] == reason
    _assert_clean(manager)


def test_compression_bomb_is_rejected(manager: SnapshotManager) -> None:
    bomb = build_zip({"bomb.bin": b"\0" * (16 * 1024 * 1024)})

    with pytest.raises(AppError) as error:
        materialize(manager, bomb)

    assert error.value.code is ErrorCode.UNSAFE_ARCHIVE
    assert error.value.details["reason"] == "suspicious_compression_ratio"
    _assert_clean(manager)


def test_declared_size_lie_is_rejected(tmp_path: Path, settings: Settings) -> None:
    policy = scan_policy_from_settings(settings)
    reader = SafeArchiveReader(policy)
    payload = build_zip({"a.txt": "x" * 500})
    archive_path = tmp_path / "lie.zip"
    archive_path.write_bytes(payload)
    destination = tmp_path / "out"
    destination.mkdir()

    with zipfile.ZipFile(archive_path) as archive:
        plan = reader.validate(archive, archive_size_bytes=len(payload))
        tampered = replace(
            plan,
            members=(replace(plan.members[0], declared_size=10),),
            declared_total_bytes=10,
        )
        with pytest.raises(AppError) as error:
            reader.extract(archive, tampered, destination)

    assert error.value.code is ErrorCode.UNSAFE_ARCHIVE
    assert error.value.details["reason"] == "declared_size_mismatch"
    assert list(destination.iterdir()) == []


def test_corrupted_member_aborts_the_snapshot_and_cleans_up(manager: SnapshotManager) -> None:
    """A member that fails its CRC must fail the snapshot, not be half-indexed."""
    with pytest.raises(AppError) as error:
        materialize(manager, corrupt_member_zip())

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "corrupt_archive"
    # The first member was already written when the failure happened.
    _assert_clean(manager)


def test_over_long_archive_root_prefix_is_rejected(manager: SnapshotManager) -> None:
    """The stripped root prefix must respect RepositorySnapshot's length bound."""
    payload = build_zip({"a.txt": "x"}, root="r" * 600)

    with pytest.raises(AppError) as error:
        materialize(manager, payload)

    assert error.value.code is ErrorCode.UNSAFE_ARCHIVE
    assert error.value.details["reason"] == "root_prefix_too_long"
    _assert_clean(manager)


def test_file_and_directory_with_the_same_name_conflict(manager: SnapshotManager) -> None:
    payload = raw_zip([("x", b"1"), ("x/", b"")])

    with pytest.raises(AppError) as error:
        materialize(manager, payload)

    assert error.value.code is ErrorCode.UNSAFE_ARCHIVE
    assert error.value.details["reason"] == "path_conflict"
    _assert_clean(manager)


def test_non_zip_payload_is_a_download_failure(manager: SnapshotManager) -> None:
    with pytest.raises(AppError) as error:
        materialize(manager, b"<html>definitely not a zip</html>")

    assert error.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert error.value.details["reason"] == "invalid_zip"
    _assert_clean(manager)


def test_archive_without_files_is_an_empty_repository(manager: SnapshotManager) -> None:
    with pytest.raises(AppError) as error:
        materialize(manager, build_zip({}))

    assert error.value.code is ErrorCode.REPOSITORY_EMPTY
    _assert_clean(manager)


def test_file_count_limit_is_enforced(settings: Settings) -> None:
    limited = SnapshotManager(settings, policy=make_scan_policy(max_files=2))
    payload = build_zip({"a.txt": "a", "b.txt": "b", "c.txt": "c"})

    with pytest.raises(AppError) as error:
        materialize(limited, payload)

    assert error.value.code is ErrorCode.REPOSITORY_TOO_LARGE
    assert error.value.details["reason"] == "file_count"
    _assert_clean(limited)


def test_declared_extracted_size_limit_is_enforced(settings: Settings) -> None:
    policy = make_scan_policy(max_archive_bytes=1024, max_extracted_bytes=1024)
    limited = SnapshotManager(settings, policy=policy)
    payload = build_zip({"big.txt": "a" * 5000})

    with pytest.raises(AppError) as error:
        materialize(limited, payload)

    assert error.value.code is ErrorCode.REPOSITORY_TOO_LARGE
    assert error.value.details["reason"] == "declared_extracted_size"
    _assert_clean(limited)


def test_cancelled_workspace_aborts_before_extraction(manager: SnapshotManager) -> None:
    payload = build_zip({"README.md": "# Demo\n"})
    workspace = store_archive(manager, payload)
    workspace.request_cancel()

    with pytest.raises(SnapshotAbortedError):
        manager.materialize(
            ref=make_repository_ref(),
            commit=make_commit(),
            workspace=workspace,
            archive_size_bytes=len(payload),
        )

    _assert_clean(manager, workspace)
