"""Snapshot lifecycle: isolation, release, orphan cleanup (spec §5.7 / item 17)."""

from __future__ import annotations

import uuid

import pytest

from app.core.errors import AppError
from app.domain.ports.files import SnapshotAccess
from app.infrastructure.storage.snapshot import SNAPSHOT_DIR_NAME, SnapshotManager
from tests.factories.builders import make_commit, make_repository_ref, make_snapshot
from tests.fixtures.github.archives import build_zip
from tests.fixtures.github.snapshots import materialize, snapshot_paths


def test_manager_satisfies_the_frozen_snapshot_access_port(manager: SnapshotManager) -> None:
    assert isinstance(manager, SnapshotAccess)


def test_allocate_creates_task_isolated_workspaces(manager: SnapshotManager) -> None:
    first = manager.allocate()
    second = manager.allocate()

    try:
        assert first.snapshot_id != second.snapshot_id
        assert first.root.is_dir() and first.tmp_dir.is_dir()
        assert second.root.is_dir() and second.tmp_dir.is_dir()
        assert first.root != second.root
        assert manager.managed_count == 2
    finally:
        manager.discard(first)
        manager.discard(second)


def test_materialize_keeps_sources_until_release(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"README.md": "# Demo\n"}))
    snapshot_dir = manager.work_dir / snapshot.snapshot_ref

    assert snapshot_dir.is_dir()
    assert (snapshot_dir / "README.md").is_file()
    assert list(manager.work_dir.rglob("archive.zip")) == []

    manager.release(snapshot)

    assert not snapshot_dir.exists()
    assert snapshot_paths(manager) == []
    assert manager.managed_count == 0


def test_release_is_idempotent_and_safe_for_unknown_snapshots(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"a.txt": "x"}))

    manager.release(snapshot)
    manager.release(snapshot)
    manager.release(make_snapshot())

    assert snapshot_paths(manager) == []


def test_discard_removes_workspace_directories(manager: SnapshotManager) -> None:
    workspace = manager.allocate()
    workspace.archive_path.write_bytes(b"partial")

    manager.discard(workspace)

    assert not workspace.root.exists()
    assert not workspace.tmp_dir.exists()
    assert manager.managed_count == 0


def test_failed_materialisation_deregisters_the_workspace(manager: SnapshotManager) -> None:
    with pytest.raises(AppError):
        materialize(manager, b"not a zip at all")

    assert manager.managed_count == 0
    assert snapshot_paths(manager) == []


def test_cleanup_orphans_removes_previous_process_leftovers(manager: SnapshotManager) -> None:
    stale_root = manager.work_dir / SNAPSHOT_DIR_NAME / str(uuid.uuid4())
    stale_tmp = manager.work_dir / "tmp" / str(uuid.uuid4())
    stale_root.mkdir(parents=True)
    stale_tmp.mkdir(parents=True)
    (stale_root / "leftover.txt").write_text("x", encoding="utf-8")
    (stale_tmp / "archive.zip").write_bytes(b"PK")

    removed = manager.cleanup_orphans()

    assert removed == 2
    assert not stale_root.exists()
    assert not stale_tmp.exists()


def test_cleanup_orphans_keeps_live_workspaces(manager: SnapshotManager) -> None:
    live = manager.allocate()

    try:
        manager.cleanup_orphans()
        assert live.root.is_dir()
    finally:
        manager.discard(live)


def test_release_all_clears_every_snapshot(manager: SnapshotManager) -> None:
    first = materialize(manager, build_zip({"a.txt": "1"}))
    second = materialize(
        manager,
        build_zip({"b.txt": "2"}),
        ref=make_repository_ref(name="other"),
        commit=make_commit(message="second"),
    )

    released = manager.release_all()

    assert released == 2
    assert not (manager.work_dir / first.snapshot_ref).exists()
    assert not (manager.work_dir / second.snapshot_ref).exists()
    assert manager.managed_count == 0


def test_two_snapshots_do_not_share_content(manager: SnapshotManager) -> None:
    first = materialize(manager, build_zip({"same.txt": "first"}))
    second = materialize(manager, build_zip({"same.txt": "second"}))

    try:
        assert manager.reader_for(first).read_text("same.txt") == "first"
        assert manager.reader_for(second).read_text("same.txt") == "second"
        assert first.snapshot_id != second.snapshot_id
    finally:
        manager.release(first)
        manager.release(second)
