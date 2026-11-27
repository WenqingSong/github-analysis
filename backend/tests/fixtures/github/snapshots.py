"""Helpers that drive :class:`SnapshotManager` without any network access."""

from __future__ import annotations

from pathlib import Path

from app.domain.models.repository import CommitInfo, RepositoryRef
from app.domain.models.snapshot import RepositorySnapshot
from app.infrastructure.storage.snapshot import SnapshotManager, SnapshotWorkspace
from tests.factories.builders import make_commit, make_repository_ref


def store_archive(manager: SnapshotManager, payload: bytes) -> SnapshotWorkspace:
    workspace = manager.allocate()
    workspace.archive_path.write_bytes(payload)
    return workspace


def materialize(
    manager: SnapshotManager,
    payload: bytes,
    *,
    ref: RepositoryRef | None = None,
    commit: CommitInfo | None = None,
) -> RepositorySnapshot:
    workspace = store_archive(manager, payload)
    return manager.materialize(
        ref=ref or make_repository_ref(),
        commit=commit or make_commit(),
        workspace=workspace,
        archive_size_bytes=len(payload),
    )


def snapshot_paths(manager: SnapshotManager) -> list[Path]:
    """Every path currently left under ``WORK_DIR`` (must be empty after cleanup)."""
    if not manager.work_dir.exists():
        return []
    return sorted(path for path in manager.work_dir.rglob("*") if path.is_file())


__all__ = ["materialize", "snapshot_paths", "store_archive"]
