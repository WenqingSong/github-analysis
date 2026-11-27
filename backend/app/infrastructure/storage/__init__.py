"""Snapshot storage: safe archive reading, file index and workspace lifecycle.

Public entry points for other modules (BE-03/BE-04 consume ``FileInventory`` +
``FileReader``, BE-09 assembles ``SnapshotManager``):

* :class:`SnapshotManager` — ``SnapshotAccess`` implementation, owns workspaces
  and produces the inventory;
* :class:`SnapshotFileReader` — confined ``FileReader``;
* :func:`scan_policy_from_settings` — single place where limits are derived.
"""

from app.infrastructure.storage.archive import (
    ArchiveMember,
    ArchivePlan,
    ExtractedFile,
    SafeArchiveReader,
)
from app.infrastructure.storage.inventory import (
    InventoryBuilder,
    file_extension,
    name_is_binary,
    name_is_text,
    path_is_excluded,
)
from app.infrastructure.storage.policy import scan_policy_from_settings
from app.infrastructure.storage.reader import SnapshotFileReader
from app.infrastructure.storage.snapshot import (
    SNAPSHOT_DIR_NAME,
    SnapshotAbortedError,
    SnapshotManager,
    SnapshotWorkspace,
)

__all__ = [
    "SNAPSHOT_DIR_NAME",
    "ArchiveMember",
    "ArchivePlan",
    "ExtractedFile",
    "InventoryBuilder",
    "SafeArchiveReader",
    "SnapshotAbortedError",
    "SnapshotFileReader",
    "SnapshotManager",
    "SnapshotWorkspace",
    "file_extension",
    "name_is_binary",
    "name_is_text",
    "path_is_excluded",
    "scan_policy_from_settings",
]
