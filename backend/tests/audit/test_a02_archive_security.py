"""A02 — repository ingestion and archive safety.

Constructed (small, controlled) hostile archives plus the real
``SafeArchiveReader`` / ``InventoryBuilder`` / ``SnapshotManager``.
No network, no large resource consumption.
"""

from __future__ import annotations

import asyncio
import io
import stat
import zipfile
from pathlib import Path

import pytest

from app.core.clock import SystemClock
from app.core.errors import AppError, ErrorCode
from app.domain.enums import ExcludedReason
from app.domain.models.scanning import ScanPolicy
from app.infrastructure.providers.url import parse_github_url
from app.infrastructure.storage.archive import SafeArchiveReader
from app.infrastructure.storage.inventory import InventoryBuilder
from app.infrastructure.storage.snapshot import SnapshotManager
from tests.audit.support import audit_settings, build_raw_zip, write_zip


def _policy(**overrides) -> ScanPolicy:
    values = {
        "version": "1.0.0",
        "max_archive_bytes": 32 * 1024 * 1024,
        "max_extracted_bytes": 64 * 1024 * 1024,
        "max_files": 100,
        "max_file_bytes": 2 * 1024 * 1024,
        "max_text_bytes": 1024 * 1024,
        "timeout_seconds": 60,
        "max_concurrent": 1,
        "max_queued": 4,
        "excluded_patterns": (),
    }
    values.update(overrides)
    return ScanPolicy(**values)


def _validate(tmp_path: Path, entries, policy: ScanPolicy | None = None):
    path = write_zip(tmp_path / "archive.zip", entries)
    reader = SafeArchiveReader(policy or _policy())
    with zipfile.ZipFile(path) as archive:
        return reader.validate(archive, archive_size_bytes=path.stat().st_size)


def _expect(code: ErrorCode, call, *, reason: str | None = None):
    with pytest.raises(AppError) as raised:
        call()
    assert raised.value.code is code, raised.value
    if reason is not None:
        assert raised.value.details.get("reason") == reason, raised.value.details
    return raised.value


# ---------------------------------------------------------------------------
# Path safety
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("member", "reason"),
    [
        ("../evil.txt", "path_traversal"),
        ("root/../../evil.txt", "path_traversal"),
        ("/etc/passwd", "absolute_path"),
        ("root\\evil.txt", "backslash_separator"),
        ("C:/Windows/System32/drivers/etc/hosts", "windows_drive_path"),
        ("root/./evil.txt", "path_traversal"),
        ("root//evil.txt", "path_traversal"),
        ("root/" + "a" * 1100 + ".txt", "path_too_long"),
    ],
)
def test_hostile_member_paths_are_rejected(tmp_path, member, reason):
    _expect(
        ErrorCode.UNSAFE_ARCHIVE,
        lambda: _validate(tmp_path, [(member, b"x", None)]),
        reason=reason,
    )


def test_duplicate_member_is_rejected(tmp_path):
    _expect(
        ErrorCode.UNSAFE_ARCHIVE,
        lambda: _validate(
            tmp_path,
            [("root/a.txt", b"one", None), ("root/a.txt", b"two", None)],
        ),
        reason="duplicate_path",
    )


def test_file_directory_conflict_is_rejected(tmp_path):
    _expect(
        ErrorCode.UNSAFE_ARCHIVE,
        lambda: _validate(tmp_path, [("root/a", b"x", None), ("root/a/b.txt", b"y", None)]),
        reason="path_conflict",
    )


def test_multiple_archive_roots_are_rejected(tmp_path):
    _expect(
        ErrorCode.UNSAFE_ARCHIVE,
        lambda: _validate(tmp_path, [("one/a.txt", b"x", None), ("two/b.txt", b"y", None)]),
        reason="multiple_archive_roots",
    )


@pytest.mark.parametrize("mode", [stat.S_IFLNK | 0o777, stat.S_IFIFO | 0o644, stat.S_IFCHR | 0o644])
def test_symlink_and_special_members_are_rejected(tmp_path, mode):
    info = zipfile.ZipInfo("root/link")
    info.external_attr = mode << 16
    info.compress_type = zipfile.ZIP_STORED
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(info, "/etc/passwd")
    path = tmp_path / "special.zip"
    path.write_bytes(buffer.getvalue())
    reader = SafeArchiveReader(_policy())
    with zipfile.ZipFile(path) as archive:
        _expect(
            ErrorCode.UNSAFE_ARCHIVE,
            lambda: reader.validate(archive, archive_size_bytes=path.stat().st_size),
        )


def test_lying_declared_size_is_detected(tmp_path):
    """A declared size that does not match the payload must abort the snapshot.

    Either the byte counter (``declared_size_mismatch``) or the ZIP CRC check
    (``corrupt_archive``) must fire; a silently truncated file would be a real
    integrity defect.
    """
    settings = audit_settings(tmp_path)
    manager = SnapshotManager(settings, policy=_policy(), clock=SystemClock())
    workspace = manager.allocate()
    workspace.archive_path.write_bytes(build_raw_zip([("root/big.txt", b"A" * 100, 500)]))
    with pytest.raises(AppError) as raised:
        manager.materialize(
            ref=parse_github_url("https://github.com/owner/repo"),
            commit=_commit(),
            workspace=workspace,
            archive_size_bytes=workspace.archive_path.stat().st_size,
        )
    assert raised.value.code in {
        ErrorCode.UNSAFE_ARCHIVE,
        ErrorCode.SNAPSHOT_DOWNLOAD_FAILED,
    }, raised.value
    # The failed snapshot never stays on disk.
    assert not workspace.root.exists()
    assert manager.managed_count == 0


def test_compression_bomb_ratio_is_rejected(tmp_path):
    """9 MB of zeros deflates far below the 1/600 ratio gate (bounded resource)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("root/bomb.txt", b"\x00" * (9 * 1024 * 1024))
    path = tmp_path / "bomb.zip"
    path.write_bytes(buffer.getvalue())
    reader = SafeArchiveReader(_policy())
    with zipfile.ZipFile(path) as archive:
        _expect(
            ErrorCode.UNSAFE_ARCHIVE,
            lambda: reader.validate(archive, archive_size_bytes=path.stat().st_size),
            reason="suspicious_compression_ratio",
        )


def test_corrupt_zip_is_a_download_failure(tmp_path):
    settings = audit_settings(tmp_path)
    manager = SnapshotManager(settings, policy=_policy(), clock=SystemClock())
    workspace = manager.allocate()
    workspace.archive_path.write_bytes(b"PK\x03\x04 this is not a zip file")
    with pytest.raises(AppError) as raised:
        manager.materialize(
            ref=parse_github_url("https://github.com/owner/repo"),
            commit=_commit(),
            workspace=workspace,
            archive_size_bytes=workspace.archive_path.stat().st_size,
        )
    assert raised.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert not workspace.root.exists()
    assert manager.managed_count == 0


def _commit():
    from datetime import datetime, timezone

    from app.domain.models.repository import CommitInfo

    return CommitInfo(
        sha="a" * 40,
        branch="main",
        committed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        message="audit",
    )


# ---------------------------------------------------------------------------
# Extraction: no silent overwrite, containment
# ---------------------------------------------------------------------------
def test_case_and_unicode_variants_do_not_overwrite_each_other(tmp_path):
    entries = [
        ("root/README.md", b"upper", None),
        ("root/readme.md", b"lower", None),
        ("root/caf\u00e9.md", b"nfc", None),
        ("root/cafe\u0301.md", b"nfd", None),
        ("root/ARCHIVE.txt", b"keep", None),
    ]
    path = write_zip(tmp_path / "variants.zip", entries)
    reader = SafeArchiveReader(_policy())
    destination = tmp_path / "out"
    destination.mkdir()
    with zipfile.ZipFile(path) as archive:
        plan = reader.validate(archive, archive_size_bytes=path.stat().st_size)
        extracted = reader.extract(archive, plan, destination)
    assert len(extracted) == 5
    assert (destination / "README.md").read_bytes() == b"upper"
    assert (destination / "readme.md").read_bytes() == b"lower"
    assert (destination / "caf\u00e9.md").read_bytes() == b"nfc"
    assert (destination / "cafe\u0301.md").read_bytes() == b"nfd"


def test_traversal_cannot_escape_the_destination(tmp_path):
    path = write_zip(tmp_path / "ok.zip", [("root/sub/file.txt", b"data", None)])
    reader = SafeArchiveReader(_policy())
    destination = tmp_path / "out"
    destination.mkdir()
    with zipfile.ZipFile(path) as archive:
        plan = reader.validate(archive, archive_size_bytes=path.stat().st_size)
        reader.extract(archive, plan, destination)
    assert (destination / "sub" / "file.txt").read_text() == "data"
    assert not (tmp_path / "file.txt").exists()


# ---------------------------------------------------------------------------
# URL validation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "url",
    [
        "https://gitlab.com/owner/repo",
        "https://github.com.evil.example/owner/repo",
        "https://github.com@evil.example/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://github.com:8443/owner/repo",
        "https://github.com/owner/repo?ref=main",
        "https://github.com/owner/repo#fragment",
        "https://github.com/owner/%2e%2e/repo",
        "https://github.com/owner/../repo",
        "http://github.com/owner/repo",
        "ftp://github.com/owner/repo",
        "https://github.com/owner",
        "https://github.com/owner/repo/tree/main",
        " https://github.com/owner/repo",
        "https://github.com/owner/repo\n",
        "https://[::1]/owner/repo",
    ],
)
def test_url_validator_rejects_every_unsafe_form(url):
    with pytest.raises(AppError) as raised:
        parse_github_url(url)
    assert raised.value.code in {
        ErrorCode.INVALID_REPOSITORY_URL,
        ErrorCode.UNSUPPORTED_PROVIDER,
    }


def test_url_validator_normalises_case_and_git_suffix():
    ref = parse_github_url("https://WWW.GitHub.com/Some-Owner/Some-Repo.git")
    assert ref.owner == "some-owner"
    assert ref.name == "some-repo"
    assert ref.canonical_url == "https://github.com/some-owner/some-repo"

    trailing = parse_github_url("https://github.com/owner/repo.git/")
    assert (trailing.owner, trailing.name) == ("owner", "repo")


# ---------------------------------------------------------------------------
# Inventory: every file accounted for (coverage input)
# ---------------------------------------------------------------------------
def test_inventory_classifies_env_utf16_hidden_and_truncated_files(tmp_path):
    utf16 = "SECRET_TOKEN = 'audit-marker'\n".encode("utf-16")
    big = (b"line of text\n" * 140_000)[:1_500_000]
    entries = [
        ("root/.env", b"DATABASE_URL=sqlite:///demo.db\n", None),
        ("root/.env.example", b"DATABASE_URL=\n", None),
        ("root/.gitignore", b"*.log\n", None),
        ("root/.hidden_config", b"key=value\n", None),
        ("root/no_extension", b"#!/bin/sh\necho hi\n", None),
        ("root/utf16.py", utf16, None),
        ("root/poetry.lock", b"[[package]]\nname='x'\n", None),
        ("root/big.txt", big, None),
        ("root/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", None),
        ("root/archive.zip", b"PK\x03\x04binary", None),
    ]
    path = write_zip(tmp_path / "inventory.zip", entries)
    reader = SafeArchiveReader(_policy())
    destination = tmp_path / "out"
    destination.mkdir()
    with zipfile.ZipFile(path) as archive:
        plan = reader.validate(archive, archive_size_bytes=path.stat().st_size)
        extracted = reader.extract(archive, plan, destination)
    inventory = InventoryBuilder(_policy(), SystemClock()).build(
        commit_sha="a" * 40,
        root_prefix=plan.root_prefix,
        files=extracted,
        root=destination,
    )
    by_path = inventory.by_path()
    # Committed secrets/env files are never silently dropped (CONTRACTS §10.10).
    assert by_path[".env"].eligible is True
    assert by_path[".env.example"].eligible is True
    assert by_path[".gitignore"].eligible is True
    assert by_path[".hidden_config"].eligible is True
    assert by_path["no_extension"].eligible is True
    # UTF-16 BOM is detected and decoded (not treated as binary).
    assert by_path["utf16.py"].eligible is True
    assert by_path["utf16.py"].encoding in {"utf-16", "utf-16-le", "utf-16-be"}
    # Oversized text stays text but is marked truncated, never "scanned fully".
    assert by_path["big.txt"].eligible is True
    assert by_path["big.txt"].truncated is True
    # Real binaries are excluded with an explicit reason.
    assert by_path["logo.png"].eligible is False
    assert by_path["logo.png"].excluded_reason is ExcludedReason.BINARY
    assert by_path["archive.zip"].excluded_reason is ExcludedReason.BINARY
    # Accounting identities hold.
    assert inventory.total_size_bytes == sum(entry.size_bytes for entry in inventory.files)
    assert inventory.text_size_bytes == sum(
        entry.size_bytes for entry in inventory.files if entry.is_text
    )


# ---------------------------------------------------------------------------
# Redirect handling and token forwarding (MockTransport, no real network)
# ---------------------------------------------------------------------------
def _commit_payload(sha: str) -> dict:
    return {
        "sha": sha,
        "commit": {
            "message": "audit",
            "committer": {"date": "2026-01-01T00:00:00Z"},
            "author": {"name": "audit", "date": "2026-01-01T00:00:00Z"},
        },
    }


def test_archive_redirect_to_an_untrusted_host_is_refused(tmp_path):
    import httpx

    from app.core.errors import AppError, ErrorCode
    from app.infrastructure.providers.github import GitHubProvider

    sha = "a" * 40
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "api.github.com":
            return httpx.Response(200, json=_commit_payload(sha))
        return httpx.Response(302, headers={"location": "https://evil.example/x.zip"})

    settings = audit_settings(tmp_path, github_token="ghp_" + "A" * 36)
    snapshots = SnapshotManager(settings, policy=_policy(), clock=SystemClock())
    provider = GitHubProvider(settings, snapshots=snapshots, transport=httpx.MockTransport(handler))
    ref = parse_github_url("https://github.com/owner/repo")
    with pytest.raises(AppError) as raised:
        asyncio.run(provider.fetch_snapshot(ref, sha))
    assert raised.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED
    assert raised.value.details.get("reason") == "untrusted_redirect"

    hosts = [request.url.host for request in seen]
    assert "evil.example" not in hosts  # rejected before any connection
    api_calls = [r for r in seen if r.url.host == "api.github.com"]
    assert api_calls and "authorization" in {k.lower() for k in api_calls[0].headers}
    archive_calls = [r for r in seen if r.url.host != "api.github.com"]
    assert archive_calls
    for request in archive_calls:
        assert "authorization" not in {k.lower() for k in request.headers}, request.url
    assert snapshots.managed_count == 0
    asyncio.run(provider.aclose())
    assert not any((Path(settings.work_dir) / "snapshots").iterdir())


@pytest.mark.parametrize(
    "location",
    [
        "http://codeload.github.com/owner/repo/zip/" + "a" * 40,
        "https://user:pass@codeload.github.com/owner/repo/zip/x",
        "https://codeload.github.com:8443/owner/repo/zip/x",
        "https://evil.example/x.zip",
        "https://codeload.github.com.evil.example/x.zip",
        "//evil.example/x.zip",
    ],
)
def test_redirect_targets_are_validated_per_hop(tmp_path, location):
    from app.core.errors import AppError, ErrorCode
    from app.infrastructure.providers.github import GitHubProvider

    settings = audit_settings(tmp_path)
    provider = GitHubProvider(
        settings,
        snapshots=SnapshotManager(settings, policy=_policy(), clock=SystemClock()),
    )
    with pytest.raises(AppError) as raised:
        provider._trusted_redirect(
            "https://codeload.github.com/owner/repo/zip/" + "a" * 40, location
        )
    assert raised.value.code is ErrorCode.SNAPSHOT_DOWNLOAD_FAILED


def test_redirect_to_a_trusted_host_is_allowed(tmp_path):
    from app.infrastructure.providers.github import GitHubProvider

    settings = audit_settings(tmp_path)
    provider = GitHubProvider(
        settings,
        snapshots=SnapshotManager(settings, policy=_policy(), clock=SystemClock()),
    )
    target = provider._trusted_redirect(
        "https://codeload.github.com/owner/repo/zip/" + "a" * 40,
        "https://codeload.github.com/owner/repo/zip/" + "b" * 40,
    )
    assert target.endswith("b" * 40)
