"""FileReader contract: normalisation, eligibility, confinement, concurrency (§5.6)."""

from __future__ import annotations

import codecs
import threading
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.domain.models.snapshot import FileEntry
from app.domain.ports.files import (
    FileDecodeError,
    FileNotEligibleError,
    FileNotFoundInSnapshotError,
    FileReader,
    FileTooLargeError,
)
from app.infrastructure.storage.reader import SnapshotFileReader
from app.infrastructure.storage.snapshot import SnapshotManager
from tests.factories.builders import make_file_entry, make_snapshot
from tests.fixtures.github.archives import build_zip
from tests.fixtures.github.snapshots import materialize


def test_reader_satisfies_the_frozen_file_reader_port(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"a.txt": "x"}))
    try:
        assert isinstance(manager.reader_for(snapshot), FileReader)
    finally:
        manager.release(snapshot)


def test_reader_returns_normalised_text(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"notes.txt": "a\r\nb\rc\n"}))
    try:
        assert manager.reader_for(snapshot).read_text("notes.txt") == "a\nb\nc\n"
    finally:
        manager.release(snapshot)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "../outside.txt",
        "../../etc/passwd",
        "src/../../outside.txt",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "src\\..\\..\\outside.txt",
        "unknown.txt",
        "src",
    ],
)
def test_reader_only_serves_inventory_paths(manager: SnapshotManager, path: str) -> None:
    snapshot = materialize(manager, build_zip({"src/app.py": "print('hi')\n"}))
    try:
        with pytest.raises(FileNotFoundInSnapshotError):
            manager.reader_for(snapshot).read_text(path)
    finally:
        manager.release(snapshot)


def test_reader_rejects_non_string_paths(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"a.txt": "x"}))
    try:
        with pytest.raises(FileNotFoundInSnapshotError):
            manager.reader_for(snapshot).read_text(None)  # type: ignore[arg-type]
    finally:
        manager.release(snapshot)


def test_reader_rejects_binary_and_excluded_entries(manager: SnapshotManager) -> None:
    snapshot = materialize(
        manager,
        build_zip({"logo.png": b"\x89PNG\r\n\x1a\n\x00", "node_modules/x.js": "x\n"}),
    )
    try:
        reader = manager.reader_for(snapshot)
        with pytest.raises(FileNotEligibleError):
            reader.read_text("logo.png")
        with pytest.raises(FileNotEligibleError):
            reader.read_text("node_modules/x.js")
    finally:
        manager.release(snapshot)


def test_reader_raises_file_decode_error_for_undecodable_entries(
    manager: SnapshotManager,
) -> None:
    snapshot = materialize(manager, build_zip({"mixed.txt": b"# t\n" + b"a" * 9000 + b"\xff"}))
    try:
        reader = manager.reader_for(snapshot)
        with pytest.raises(FileDecodeError):
            reader.read_text("mixed.txt")
        # The failure must not leak file content into the message.
        with pytest.raises(FileDecodeError) as error:
            reader.read_text("mixed.txt")
        assert "aaa" not in str(error.value)
    finally:
        manager.release(snapshot)


def test_reader_enforces_the_text_limit(tmp_path: Path) -> None:
    entry = make_file_entry("big.txt", size_bytes=100)
    reader = SnapshotFileReader(
        root=tmp_path,
        entries={"big.txt": entry},
        max_text_bytes=10,
    )

    with pytest.raises(FileTooLargeError):
        reader.read_text("big.txt")


def test_reader_fails_after_release(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"a.txt": "content"}))
    reader = manager.reader_for(snapshot)
    assert reader.read_text("a.txt") == "content"

    manager.release(snapshot)

    with pytest.raises(FileNotFoundInSnapshotError):
        reader.read_text("a.txt")
    with pytest.raises(FileNotFoundInSnapshotError):
        manager.reader_for(snapshot)


def test_reader_for_an_unmanaged_snapshot_is_rejected(manager: SnapshotManager) -> None:
    with pytest.raises(FileNotFoundInSnapshotError):
        manager.reader_for(make_snapshot())
    with pytest.raises(FileNotFoundInSnapshotError):
        manager.inventory_for(make_snapshot())


def test_reader_refuses_symlink_escapes(tmp_path: Path) -> None:
    root = tmp_path / "snapshot"
    root.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret", encoding="utf-8")
    (root / "link.txt").symlink_to(secret)
    entries = {"link.txt": make_file_entry("link.txt", size_bytes=10)}

    reader = SnapshotFileReader(root=root, entries=entries, max_text_bytes=1024)

    with pytest.raises(FileNotEligibleError):
        reader.read_text("link.txt")


def test_reader_is_thread_safe(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"a.txt": "alpha\n", "b.txt": "beta\n"}))
    reader = manager.reader_for(snapshot)
    results: list[tuple[str, str]] = []
    lock = threading.Lock()

    def worker() -> None:
        for _ in range(20):
            value = (reader.read_text("a.txt"), reader.read_text("b.txt"))
            with lock:
                results.append(value)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        manager.release(snapshot)

    assert len(results) == 160
    assert set(results) == {("alpha\n", "beta\n")}


def test_reader_strips_the_bom(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"bom.md": codecs.BOM_UTF8 + b"# Hi\n"}))
    try:
        assert manager.reader_for(snapshot).read_text("bom.md") == "# Hi\n"
    finally:
        manager.release(snapshot)


def test_inventory_entries_are_immutable_domain_models(manager: SnapshotManager) -> None:
    snapshot = materialize(manager, build_zip({"a.txt": "content"}))
    try:
        entry = manager.inventory_for(snapshot).by_path()["a.txt"]
        assert isinstance(entry, FileEntry)
        with pytest.raises(ValidationError):
            entry.is_text = False  # type: ignore[misc]
    finally:
        manager.release(snapshot)
