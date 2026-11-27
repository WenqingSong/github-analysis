"""Snapshot lifecycle: task-isolated workspaces, extraction and release.

A snapshot is created by :meth:`SnapshotManager.materialize` and lives until the
orchestration layer calls :meth:`SnapshotManager.release` in a ``finally``
block. The manager never deletes a workspace on its own while it is registered,
because a scanner or subprocess may still be reading it.
"""

from __future__ import annotations

import logging
import os
import shutil
import threading
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from app.core.clock import SystemClock
from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.domain.models.repository import CommitInfo, RepositoryRef
from app.domain.models.scanning import ScanPolicy
from app.domain.models.snapshot import FileInventory, RepositorySnapshot
from app.domain.ports.files import FileNotFoundInSnapshotError, FileReader
from app.domain.ports.support import Clock
from app.infrastructure.security.staging import cleanup_stale_staging
from app.infrastructure.storage.archive import ArchivePlan, ExtractedFile, SafeArchiveReader
from app.infrastructure.storage.inventory import InventoryBuilder
from app.infrastructure.storage.policy import scan_policy_from_settings
from app.infrastructure.storage.reader import SnapshotFileReader

logger = logging.getLogger("repolens.snapshot")

SNAPSHOT_DIR_NAME = "snapshots"
TEMP_DIR_NAME = "tmp"
ARCHIVE_FILE_NAME = "archive.zip"


class SnapshotAbortedError(Exception):
    """Raised inside a worker when its workspace was cancelled."""


class SnapshotWorkspace:
    """Directories and archive slot belonging to one in-flight snapshot."""

    __slots__ = ("_cancel", "_closed", "archive_path", "root", "snapshot_id", "tmp_dir")

    def __init__(self, snapshot_id: uuid.UUID, root: Path, tmp_dir: Path) -> None:
        self.snapshot_id = snapshot_id
        self.root = root
        self.tmp_dir = tmp_dir
        self.archive_path = tmp_dir / ARCHIVE_FILE_NAME
        self._cancel = threading.Event()
        self._closed = False

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def request_cancel(self) -> None:
        self._cancel.set()

    def raise_if_cancelled(self) -> None:
        if self._cancel.is_set():
            raise SnapshotAbortedError("snapshot workspace was cancelled")

    def remove_archive(self) -> None:
        """Drop the downloaded archive as soon as it has been extracted."""
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def dispose(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._cancel.set()
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.tmp_dir, ignore_errors=True)


@dataclass
class _ManagedSnapshot:
    workspace: SnapshotWorkspace
    inventory: FileInventory | None = None
    released: threading.Event = field(default_factory=threading.Event)
    created_at: datetime | None = None


class SnapshotManager:
    """Implements :class:`~app.domain.ports.files.SnapshotAccess` plus indexing."""

    def __init__(
        self,
        settings: Settings,
        *,
        policy: ScanPolicy | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._work_dir = Path(settings.work_dir)
        self._policy = policy or scan_policy_from_settings(settings)
        self._clock = clock or SystemClock()
        self._root = self._work_dir / SNAPSHOT_DIR_NAME
        self._tmp_root = self._work_dir / TEMP_DIR_NAME
        self._archives = SafeArchiveReader(self._policy)
        self._inventory = InventoryBuilder(self._policy, self._clock)
        self._lock = threading.Lock()
        self._managed: dict[str, _ManagedSnapshot] = {}

    # -- configuration ---------------------------------------------------
    @property
    def policy(self) -> ScanPolicy:
        return self._policy

    @property
    def work_dir(self) -> Path:
        return self._work_dir

    @property
    def managed_count(self) -> int:
        with self._lock:
            return len(self._managed)

    # -- allocation ------------------------------------------------------
    def allocate(self) -> SnapshotWorkspace:
        """Create an isolated workspace and its archive slot."""
        snapshot_id = uuid.uuid4()
        root = self._root / str(snapshot_id)
        tmp_dir = self._tmp_root / str(snapshot_id)
        os.makedirs(self._root, mode=0o700, exist_ok=True)
        os.makedirs(self._tmp_root, mode=0o700, exist_ok=True)
        root.mkdir(mode=0o700, exist_ok=False)
        tmp_dir.mkdir(mode=0o700, exist_ok=False)
        workspace = SnapshotWorkspace(snapshot_id, root, tmp_dir)
        with self._lock:
            self._managed[str(snapshot_id)] = _ManagedSnapshot(
                workspace=workspace,
                created_at=self._clock.now(),
            )
        return workspace

    # -- materialisation (blocking, run in a worker thread) --------------
    def materialize(
        self,
        *,
        ref: RepositoryRef,
        commit: CommitInfo,
        workspace: SnapshotWorkspace,
        archive_size_bytes: int,
    ) -> RepositorySnapshot:
        """Validate the archive, extract it, index it and register the snapshot."""
        managed = self._managed_entry(workspace.snapshot_id)
        try:
            if archive_size_bytes <= 0:
                raise AppError(
                    ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
                    "Downloaded archive is empty",
                    details={"reason": "empty_archive"},
                )
            if archive_size_bytes > self._policy.max_archive_bytes:
                raise AppError(
                    ErrorCode.REPOSITORY_TOO_LARGE,
                    "Repository archive exceeds the configured limits",
                    details={"reason": "archive_size", "limit": self._policy.max_archive_bytes},
                )
            workspace.raise_if_cancelled()
            plan, extracted = self._extract(workspace, archive_size_bytes)
            inventory = self._inventory.build(
                commit_sha=commit.sha,
                root_prefix=plan.root_prefix,
                files=extracted,
                root=workspace.root,
            )
            if not inventory.files:
                raise AppError(
                    ErrorCode.REPOSITORY_EMPTY,
                    "Repository contains no scannable files",
                    details={"reason": "empty_archive"},
                )
            workspace.raise_if_cancelled()

            snapshot = RepositorySnapshot(
                snapshot_id=workspace.snapshot_id,
                repository=ref,
                commit=commit,
                snapshot_ref=f"{SNAPSHOT_DIR_NAME}/{workspace.snapshot_id}",
                root_prefix=plan.root_prefix,
                archive_size_bytes=archive_size_bytes,
                extracted_size_bytes=inventory.total_size_bytes,
                file_count=len(inventory.files),
                fetched_at=self._clock.now(),
            )
            managed.inventory = inventory
            workspace.remove_archive()
            logger.info(
                "snapshot materialised",
                extra={
                    "context": {
                        "snapshot_id": str(workspace.snapshot_id),
                        "commit_sha": commit.sha,
                        "file_count": len(inventory.files),
                        "archive_bytes": archive_size_bytes,
                        "extracted_bytes": inventory.total_size_bytes,
                    }
                },
            )
            return snapshot
        except BaseException:
            self.discard(workspace)
            raise

    def _extract(
        self, workspace: SnapshotWorkspace, archive_size_bytes: int
    ) -> tuple[ArchivePlan, tuple[ExtractedFile, ...]]:
        try:
            with zipfile.ZipFile(workspace.archive_path) as archive:
                plan = self._archives.validate(archive, archive_size_bytes=archive_size_bytes)
                workspace.raise_if_cancelled()
                if not plan.members:
                    raise AppError(
                        ErrorCode.REPOSITORY_EMPTY,
                        "Repository contains no scannable files",
                        details={"reason": "empty_archive"},
                    )
                extracted = self._archives.extract(
                    archive,
                    plan,
                    workspace.root,
                    cancel=workspace.raise_if_cancelled,
                )
        except zipfile.BadZipFile as exc:
            raise AppError(
                ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
                "Repository archive is not a valid ZIP file",
                details={"reason": "invalid_zip"},
            ) from exc
        return plan, extracted

    # -- access ----------------------------------------------------------
    def inventory_for(self, snapshot: RepositorySnapshot) -> FileInventory:
        managed = self._managed_entry(snapshot.snapshot_id)
        if managed.released.is_set():
            raise FileNotFoundInSnapshotError(
                f"snapshot {snapshot.snapshot_id} has already been released"
            )
        if managed.inventory is None:  # pragma: no cover - defensive
            raise FileNotFoundInSnapshotError(f"snapshot {snapshot.snapshot_id} has no inventory")
        return managed.inventory

    def reader_for(self, snapshot: RepositorySnapshot) -> FileReader:
        managed = self._managed_entry(snapshot.snapshot_id)
        if managed.released.is_set():
            raise FileNotFoundInSnapshotError(
                f"snapshot {snapshot.snapshot_id} has already been released"
            )
        if managed.inventory is None:  # pragma: no cover - defensive
            raise FileNotFoundInSnapshotError(f"snapshot {snapshot.snapshot_id} has no inventory")
        return SnapshotFileReader(
            root=managed.workspace.root,
            entries=managed.inventory.by_path(),
            max_text_bytes=self._policy.max_text_bytes,
            released=managed.released,
        )

    # -- cleanup ---------------------------------------------------------
    def release(self, snapshot: RepositorySnapshot) -> None:
        """Delete the workspace. Idempotent and never raises.

        The caller must only invoke this after every scanner and subprocess that
        used the snapshot has finished (CONTRACTS.md §4 lifecycle rule 2).
        """
        key = str(snapshot.snapshot_id)
        with self._lock:
            managed = self._managed.pop(key, None)
        self._remove_tree(self._tmp_root / key)
        if managed is None:
            self._remove_tree(self._root / key)
            return
        managed.released.set()
        self._remove_tree(managed.workspace.root)

    def discard(self, workspace: SnapshotWorkspace) -> None:
        """Drop an in-flight workspace (failed download/extraction)."""
        with self._lock:
            managed = self._managed.pop(str(workspace.snapshot_id), None)
        if managed is not None:
            managed.released.set()
        workspace.dispose()
        self._remove_tree(self._tmp_root / str(workspace.snapshot_id))

    def release_all(self) -> int:
        """Release every registered snapshot (shutdown/tests)."""
        with self._lock:
            managed = list(self._managed.values())
            self._managed.clear()
        for item in managed:
            item.released.set()
            self._remove_tree(item.workspace.root)
            self._remove_tree(item.workspace.tmp_dir)
        return len(managed)

    def cleanup_orphans(self) -> int:
        """Remove workspaces left behind by a previous process.

        Covers the two snapshot areas (``snapshots/`` and ``tmp/``) **and** the
        Gitleaks staging directories (``WORK_DIR/repolens-gitleaks-*``), which
        hold a plaintext copy of the scanned repository. The staging pass only
        matches the exact naming rule, never follows symlinks, skips directories
        a live scan owns, and never touches anything else in ``WORK_DIR``
        (BE-AUD-004 / BE-FIX-03).
        """
        with self._lock:
            known = set(self._managed)
        removed = 0
        for base in (self._root, self._tmp_root):
            if not base.is_dir():
                continue
            for child in sorted(base.iterdir()):
                if child.name in known:
                    continue
                if self._remove_tree(child):
                    removed += 1
        staging_removed = cleanup_stale_staging(self._work_dir)
        if staging_removed:
            logger.warning(
                "orphaned gitleaks staging directories removed at startup",
                extra={"context": {"count": staging_removed}},
            )
        return removed + staging_removed

    # -- internals -------------------------------------------------------
    def _managed_entry(self, snapshot_id: uuid.UUID) -> _ManagedSnapshot:
        with self._lock:
            managed = self._managed.get(str(snapshot_id))
        if managed is None:
            raise FileNotFoundInSnapshotError(f"snapshot {snapshot_id} is not managed here")
        return managed

    @staticmethod
    def _remove_tree(path: Path) -> bool:
        if not path.exists():
            return False
        try:
            shutil.rmtree(path)
        except OSError:  # pragma: no cover - best effort cleanup
            logger.warning("failed to remove snapshot path", extra={"context": {"path": str(path)}})
            return False
        return True


__all__ = [
    "ARCHIVE_FILE_NAME",
    "SNAPSHOT_DIR_NAME",
    "TEMP_DIR_NAME",
    "SnapshotAbortedError",
    "SnapshotManager",
    "SnapshotWorkspace",
]
