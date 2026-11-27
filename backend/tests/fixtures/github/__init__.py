"""Offline GitHub/Snapshot fixtures for BE-02 tests.

No network access and no real archive payloads are stored: ZIP archives are
built on demand in ``tmp_path`` and API payloads are plain dictionaries fed to
``respx``.
"""

from tests.fixtures.github.archives import (
    build_zip,
    duplicate_zip,
    raw_zip,
    special_file_zip,
    symlink_zip,
    write_zip,
)
from tests.fixtures.github.payloads import commit_payload, commits_payload, repo_payload

__all__ = [
    "build_zip",
    "commit_payload",
    "commits_payload",
    "duplicate_zip",
    "raw_zip",
    "repo_payload",
    "special_file_zip",
    "symlink_zip",
    "write_zip",
]
