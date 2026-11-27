"""On-demand ZIP archive builders, including deliberately hostile archives."""

from __future__ import annotations

import io
import stat
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path

DEFAULT_ROOT = "demo-0123456"


def _as_bytes(value: bytes | str) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


def build_zip(
    files: Mapping[str, bytes | str],
    *,
    root: str | None = DEFAULT_ROOT,
    compression: int = zipfile.ZIP_DEFLATED,
    directories: Sequence[str] = (),
) -> bytes:
    """Build an archive with an optional GitHub-like single root directory."""
    buffer = io.BytesIO()
    prefix = f"{root}/" if root else ""
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for directory in directories:
            archive.writestr(zipfile.ZipInfo(f"{prefix}{directory.rstrip('/')}/"), b"")
        for name, payload in files.items():
            archive.writestr(f"{prefix}{name}", _as_bytes(payload))
    return buffer.getvalue()


def write_zip(
    path: Path,
    files: Mapping[str, bytes | str],
    *,
    root: str | None = DEFAULT_ROOT,
    compression: int = zipfile.ZIP_DEFLATED,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build_zip(files, root=root, compression=compression))
    return path


def raw_zip(entries: Sequence[tuple[str, bytes | str]]) -> bytes:
    """Build an archive with literal member names (for traversal-style cases)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries:
            archive.writestr(name, _as_bytes(payload))
    return buffer.getvalue()


def _mode_zip(name: str, payload: bytes, mode: int) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo(name)
        info.create_system = 3
        info.external_attr = mode << 16
        archive.writestr(info, payload)
    return buffer.getvalue()


def symlink_zip(target: str = "/etc/passwd", *, root: str = DEFAULT_ROOT) -> bytes:
    """Archive containing a single symbolic link member."""
    return _mode_zip(f"{root}/link", target.encode(), stat.S_IFLNK | 0o777)


def special_file_zip(*, root: str = DEFAULT_ROOT) -> bytes:
    """Archive containing a FIFO member."""
    return _mode_zip(f"{root}/pipe", b"", stat.S_IFIFO | 0o644)


def duplicate_zip(*, root: str = DEFAULT_ROOT) -> bytes:
    """Archive declaring the same internal path twice."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{root}/README.md", b"first")
        archive.writestr(f"{root}/README.md", b"second")
    return buffer.getvalue()


def encrypted_flag_zip(*, root: str = DEFAULT_ROOT) -> bytes:
    """Archive whose member claims to be encrypted (general purpose flag bit 0).

    ``zipfile`` resets the flag when writing, so the bit is patched into the
    local header (offset 6) and the central directory (offset 8) afterwards.
    """
    data = bytearray(build_zip({"secret.txt": b"ciphertext"}, root=root))
    assert data[:4] == b"PK\x03\x04"
    data[6] |= 0x01
    central = data.find(b"PK\x01\x02")
    assert central >= 0
    data[central + 8] |= 0x01
    return bytes(data)


def corrupt_member_zip(*, root: str = DEFAULT_ROOT) -> bytes:
    """Archive whose second member fails its CRC check (simulates truncation)."""
    second = b"SECOND-MEMBER-CONTENT"
    data = bytearray(
        build_zip(
            {"first.txt": "ok\n", "second.txt": second},
            root=root,
            compression=zipfile.ZIP_STORED,
        )
    )
    offset = data.find(second)
    assert offset > 0
    data[offset] ^= 0x01
    return bytes(data)


def control_name_zip(control: str = "\x01", *, root: str = DEFAULT_ROOT) -> bytes:
    """Archive containing a control character inside a member path."""
    data = build_zip({"a_b.txt": b"x"}, root=root)
    original = f"{root}/a_b.txt".encode()
    patched = f"{root}/a{control}b.txt".encode()
    assert len(original) == len(patched)
    return data.replace(original, patched)


def nul_name_zip(*, root: str = DEFAULT_ROOT) -> bytes:
    """Archive containing a NUL byte in a member path (``zipfile`` truncates it)."""
    return control_name_zip("\x00", root=root)


__all__ = [
    "DEFAULT_ROOT",
    "build_zip",
    "control_name_zip",
    "corrupt_member_zip",
    "duplicate_zip",
    "encrypted_flag_zip",
    "nul_name_zip",
    "raw_zip",
    "special_file_zip",
    "symlink_zip",
    "write_zip",
]
