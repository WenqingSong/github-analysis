"""Private staging directories for the Gitleaks adapter (BE-AUD-004 / BE-FIX-03).

The adapter must hand *decrypted repository content* (including ``.env`` files)
to the Gitleaks binary, so it stages a copy under a private directory. A
``finally`` block is not enough: a ``SIGKILL``, an OOM kill or a host power loss
skips it and leaves plaintext credentials in the work volume.

This module owns the whole lifecycle of that directory:

* one naming rule (``repolens-gitleaks-<8 chars>``) and one location
  (the direct children of ``WORK_DIR``), so an orphan is always recognisable;
* owner-only permissions (``0700`` directory, ``0600`` files);
* removal on normal completion *and* on any exception path;
* :func:`cleanup_stale_staging`, called at startup through
  ``SnapshotManager.cleanup_orphans``, which only ever touches entries that match
  the naming rule **and** live inside ``WORK_DIR`` **and** are not symlinks and
  **and** are not currently active;
* no symlink following anywhere: a symlink is unlinked, never traversed, and
  ``shutil.rmtree`` removes links inside the tree instead of following them.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
import threading
from pathlib import Path
from types import TracebackType

logger = logging.getLogger("repolens.security.staging")

#: Fixed prefix: the only directory family this module may ever delete.
STAGING_PREFIX = "repolens-gitleaks-"
#: Owner-only access for the directory and every staged file.
STAGING_DIR_MODE = 0o700
STAGING_FILE_MODE = 0o600

#: ``tempfile.mkdtemp`` appends eight characters from ``[A-Za-z0-9_]``. The
#: stricter pattern is what keeps a similarly named foreign directory safe.
_STAGING_NAME = re.compile(rf"^{re.escape(STAGING_PREFIX)}[A-Za-z0-9_]{{6,32}}$")

_ACTIVE: set[str] = set()
_ACTIVE_LOCK = threading.Lock()


class GitleaksStaging:
    """One registered private staging root."""

    __slots__ = ("_closed", "_key", "root")

    def __init__(self, root: Path, key: str) -> None:
        self.root = root
        self._key = key
        self._closed = False

    @property
    def key(self) -> str:
        return self._key

    # -- layout ------------------------------------------------------------
    def directory(self, name: str) -> Path:
        """Create (and harden) a private child directory."""
        target = self.root / name
        target.mkdir(mode=STAGING_DIR_MODE, parents=True, exist_ok=True)
        _chmod(target, STAGING_DIR_MODE)
        return target

    def write_file(self, path: Path, data: bytes) -> None:
        """Write staged bytes with owner-only permissions."""
        write_private_bytes(path, data)

    def write_text(self, path: Path, text: str) -> None:
        write_private_text(path, text)

    # -- lifecycle ---------------------------------------------------------
    def close(self) -> None:
        """Remove the whole staging tree (idempotent, never raises)."""
        if self._closed:
            return
        self._closed = True
        _unregister(self._key)
        _remove_tree(self.root)

    def __enter__(self) -> GitleaksStaging:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


def create_staging(work_root: str | Path | None) -> GitleaksStaging:
    """Create and register a private staging root.

    ``work_root`` is the application ``WORK_DIR``; ``None`` falls back to the
    platform temporary directory (still owner-only, still prefixed).
    """
    base: Path | None = None
    if work_root is not None:
        base = Path(work_root)
        base.mkdir(mode=STAGING_DIR_MODE, parents=True, exist_ok=True)
    root = Path(
        tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=str(base) if base is not None else None)
    )
    _chmod(root, STAGING_DIR_MODE)
    staging = GitleaksStaging(root, os.path.realpath(root))
    _register(staging)
    return staging


def active_staging_roots() -> frozenset[Path]:
    """Roots that a live scan is currently using (never cleaned)."""
    with _ACTIVE_LOCK:
        return frozenset(Path(item) for item in _ACTIVE)


def cleanup_stale_staging(
    work_root: str | Path,
    *,
    active: frozenset[Path] | None = None,
) -> int:
    """Remove staging directories left behind by a previous process.

    Only direct children of ``work_root`` whose name matches the exact staging
    pattern are considered. Symlinks are unlinked (never followed), registered
    directories are skipped, and every other entry is left untouched so the
    cleanup can never delete a directory that does not belong to RepoLens.
    """
    try:
        real_base = Path(os.path.realpath(work_root))
    except (OSError, ValueError):
        return 0
    if not real_base.is_dir():
        return 0

    protected = {os.path.realpath(path) for path in (active or active_staging_roots())}
    candidates: list[tuple[str, str, bool, bool]] = []
    try:
        with os.scandir(real_base) as iterator:
            for entry in iterator:
                if not _STAGING_NAME.match(entry.name):
                    continue
                candidates.append(
                    (
                        entry.name,
                        entry.path,
                        entry.is_symlink(),
                        entry.is_dir(follow_symlinks=False),
                    )
                )
    except OSError:
        return 0

    removed = 0
    for name, raw_path, is_symlink, is_directory in sorted(candidates):
        try:
            if is_symlink:
                # Remove the link itself; its target is out of scope.
                os.unlink(raw_path)
                removed += 1
                continue
            if not is_directory:
                continue
            real = os.path.realpath(raw_path)
            if real in protected:
                continue
            if Path(real) == real_base or not Path(real).is_relative_to(real_base):
                continue
            if _remove_tree(Path(raw_path)):
                removed += 1
        except OSError:
            logger.warning(
                "could not clean a private staging directory",
                extra={"context": {"name": name}},
            )
    return removed


# ---------------------------------------------------------------------------
# Private file writes
# ---------------------------------------------------------------------------
def write_private_bytes(path: Path, data: bytes) -> None:
    """Create or truncate ``path`` with ``0600`` (never group/world readable)."""
    path.parent.mkdir(mode=STAGING_DIR_MODE, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, STAGING_FILE_MODE)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    _chmod(path, STAGING_FILE_MODE)


def write_private_text(path: Path, text: str) -> None:
    write_private_bytes(path, text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------
def _register(staging: GitleaksStaging) -> None:
    with _ACTIVE_LOCK:
        _ACTIVE.add(staging.key)


def _unregister(key: str) -> None:
    with _ACTIVE_LOCK:
        _ACTIVE.discard(key)


def _chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:  # pragma: no cover - best effort on exotic filesystems
        return


def _remove_tree(path: Path) -> bool:
    """Delete ``path`` without following links; never raises."""
    if path.is_symlink():
        try:
            os.unlink(path)
        except OSError:
            return False
        return True
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        return False
    except OSError:
        logger.warning(
            "failed to remove a private staging directory",
            extra={"context": {"name": path.name}},
        )
        return False
    return True


__all__ = [
    "STAGING_DIR_MODE",
    "STAGING_FILE_MODE",
    "STAGING_PREFIX",
    "GitleaksStaging",
    "active_staging_roots",
    "cleanup_stale_staging",
    "create_staging",
    "write_private_bytes",
    "write_private_text",
]
