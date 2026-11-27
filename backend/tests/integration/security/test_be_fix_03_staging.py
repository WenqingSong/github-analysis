"""BE-FIX-03 / BE-AUD-004: Gitleaks staging directories never outlive the process.

The staging directory holds a *plaintext copy of the scanned repository* (the
engine must hand real files to the Gitleaks binary), so its lifecycle is a
security control, not housekeeping:

* normal completion removes it;
* an exception removes it;
* a hard kill cannot remove it, so the next startup must (through
  ``SnapshotManager.cleanup_orphans``);
* cleanup must never follow a symlink and never delete a directory that is not
  ours.

The forced-termination test uses a throw-away subprocess and its own temporary
directory: it never signals a long-lived container process.
"""

from __future__ import annotations

import logging
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import app as app_package
from app.core.config import Settings
from app.infrastructure.security import staging as staging_module
from app.infrastructure.security.gitleaks import GitleaksSecretEngine
from app.infrastructure.security.redactor import HmacRedactor
from app.infrastructure.security.staging import (
    STAGING_DIR_MODE,
    STAGING_FILE_MODE,
    cleanup_stale_staging,
    create_staging,
)
from app.infrastructure.storage.snapshot import SnapshotManager
from tests.factories.builders import make_file_entry, make_inventory
from tests.fakes import InMemoryFileReader
from tests.integration.assembly.support import make_settings, running_app, scan_once

MARKER = "sk-" + "StagingFixtureNotReal01234567"
REDACTOR = HmacRedactor("be-fix-03-staging-hmac-key")
APP_ROOT = Path(app_package.__file__).resolve().parent.parent

#: Runs in a separate interpreter and leaves the staging directory behind.
_KILLED_CHILD = """
import os
from pathlib import Path

from app.infrastructure.security.staging import create_staging

staging = create_staging(Path({work_root!r}))
repo = staging.directory("repo")
staging.write_text(repo / ".env", "OPENAI_API_KEY={marker}\\n")
# A hard kill cannot run the engine's finally block.
os._exit(137)
"""


def _staging_dirs(work_root: Path) -> list[Path]:
    if not work_root.is_dir():
        return []
    return sorted(
        path
        for path in work_root.iterdir()
        if path.name.startswith("repolens-gitleaks-") and path.is_dir() and not path.is_symlink()
    )


def _orphan(work_root: Path, name: str = "repolens-gitleaks-deadbeef") -> Path:
    repo = work_root / name / "repo"
    repo.mkdir(parents=True)
    (repo / ".env").write_text(f"OPENAI_API_KEY={MARKER}\n")
    return work_root / name


# ---------------------------------------------------------------------------
# Normal / exceptional completion
# ---------------------------------------------------------------------------
def test_a_killed_scan_leaves_an_orphan_that_startup_cleanup_removes(tmp_path: Path) -> None:
    work_root = tmp_path / "work"
    script = _KILLED_CHILD.format(work_root=str(work_root), marker=MARKER)

    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(APP_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 137, completed.stderr
    orphans = _staging_dirs(work_root)
    assert len(orphans) == 1, orphans
    assert (orphans[0] / "repo" / ".env").exists()

    settings = make_settings(tmp_path)
    removed = SnapshotManager(settings).cleanup_orphans()

    assert removed >= 1
    assert _staging_dirs(work_root) == []
    assert not any(
        MARKER.encode() in path.read_bytes() for path in work_root.rglob("*") if path.is_file()
    )


def test_application_startup_removes_a_stale_staging_directory(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    orphan = _orphan(Path(settings.work_dir))
    assert orphan.exists()
    files = {
        "README.md": "# Staging\n\n## Installation\n\npip install -r requirements.txt\n\n"
        "## Usage\n\npython app.py\n",
        "requirements.txt": "click==8.1.7\n",
        "app.py": "print('staging')\n",
    }

    with running_app(settings, files=files) as client:
        scan_once(client)

    assert not orphan.exists()


def test_a_normal_engine_run_removes_its_staging_directory(tmp_path: Path) -> None:
    if shutil.which("gitleaks") is None:  # pragma: no cover - host python
        pytest.skip("gitleaks binary is not installed on this host")
    work_root = tmp_path / "work"
    files = {"app/main.py": "value = 1\n"}
    engine = GitleaksSecretEngine(REDACTOR, work_root=work_root)

    result = engine.scan(
        make_inventory((make_file_entry("app/main.py", size_bytes=10, line_count=1),)),
        InMemoryFileReader(files),
    )

    assert result.available is True
    assert _staging_dirs(work_root) == []


def test_an_engine_failure_still_removes_the_staging_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work_root = tmp_path / "work"
    engine = GitleaksSecretEngine(REDACTOR, work_root=work_root)

    def _boom(*args: object, **kwargs: object) -> object:
        raise RuntimeError("scan exploded while the staging area existed")

    monkeypatch.setattr(GitleaksSecretEngine, "_scan_in_root", _boom)
    result = engine.scan(
        make_inventory((make_file_entry("app/main.py", size_bytes=10, line_count=1),)),
        InMemoryFileReader({"app/main.py": "value = 1\n"}),
    )

    assert result.available is False
    assert _staging_dirs(work_root) == []


# ---------------------------------------------------------------------------
# Symlink and scope safety
# ---------------------------------------------------------------------------
def _victim(tmp_path: Path) -> Path:
    victim = tmp_path / "outside"
    victim.mkdir()
    (victim / "keep.txt").write_text(f"OPENAI_API_KEY={MARKER}\n")
    return victim


def test_cleanup_never_follows_a_symlinked_staging_directory(tmp_path: Path) -> None:
    work_root = tmp_path / "work"
    work_root.mkdir()
    victim = _victim(tmp_path)
    link = work_root / "repolens-gitleaks-abcdefgh"
    link.symlink_to(victim, target_is_directory=True)

    removed = cleanup_stale_staging(work_root)

    assert removed == 1
    assert not link.is_symlink()
    assert victim.is_dir()
    assert (victim / "keep.txt").exists()


def test_cleanup_never_follows_a_symlink_inside_a_staging_directory(tmp_path: Path) -> None:
    work_root = tmp_path / "work"
    repo = work_root / "repolens-gitleaks-12345678" / "repo"
    repo.mkdir(parents=True)
    (repo / ".env").write_text(f"OPENAI_API_KEY={MARKER}\n")
    victim = _victim(tmp_path)
    (repo / "escape").symlink_to(victim, target_is_directory=True)

    removed = cleanup_stale_staging(work_root)

    assert removed == 1
    assert _staging_dirs(work_root) == []
    assert (victim / "keep.txt").exists()


def test_directories_that_are_not_ours_are_never_deleted(tmp_path: Path) -> None:
    work_root = tmp_path / "work"
    foreign = [
        work_root / "repolens-data",
        work_root / "repolens-gitleaks-backup-2024",
        work_root / "another-app",
    ]
    for directory in foreign:
        directory.mkdir(parents=True)
        (directory / "keep.txt").write_text("keep me\n")
    not_a_directory = work_root / "repolens-gitleaks-notadir"
    not_a_directory.write_text("keep me too\n")

    removed = cleanup_stale_staging(work_root)

    assert removed == 0
    for directory in foreign:
        assert (directory / "keep.txt").exists()
    assert not_a_directory.exists()


def test_a_live_staging_directory_is_protected(tmp_path: Path) -> None:
    work_root = tmp_path / "work"
    staging = create_staging(work_root)
    try:
        staging.write_text(staging.directory("repo") / ".env", f"KEY={MARKER}\n")

        assert cleanup_stale_staging(work_root) == 0
        assert staging.root.is_dir()
    finally:
        staging.close()

    assert not staging.root.exists()
    assert _staging_dirs(work_root) == []


def test_staging_permissions_are_owner_only(tmp_path: Path) -> None:
    work_root = tmp_path / "work"
    staging = create_staging(work_root)
    try:
        repo = staging.directory("repo")
        target = repo / ".env"
        staging.write_text(target, f"KEY={MARKER}\n")

        assert stat.S_IMODE(staging.root.stat().st_mode) == STAGING_DIR_MODE
        assert stat.S_IMODE(repo.stat().st_mode) == STAGING_DIR_MODE
        assert stat.S_IMODE(target.stat().st_mode) == STAGING_FILE_MODE
    finally:
        staging.close()


def test_a_cleanup_failure_never_logs_the_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    work_root = tmp_path / "work"
    orphan = _orphan(work_root)

    def _denied(*args: object, **kwargs: object) -> None:
        raise PermissionError("denied by the test")

    monkeypatch.setattr(staging_module.shutil, "rmtree", _denied)
    with caplog.at_level(logging.WARNING, logger="repolens.security.staging"):
        removed = cleanup_stale_staging(work_root)

    assert removed == 0
    assert orphan.exists()  # best effort: the directory stays, but silently clean logs
    assert MARKER not in caplog.text
    assert str(orphan) not in caplog.text


def test_cleanup_of_a_missing_work_directory_is_a_no_op(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=f"sqlite:///{tmp_path / 'absent.db'}",
        work_dir=tmp_path / "absent",
        evidence_hmac_key="be-fix-03-missing-work-dir",
    )

    assert SnapshotManager(settings).cleanup_orphans() == 0
