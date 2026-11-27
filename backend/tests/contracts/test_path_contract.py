"""Acceptance test 4: POSIX relative path invariant."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.domain.models import FileEntry, validate_posix_relative_path

VALID = (
    "README.md",
    "app/main.py",
    "docs/development/CONTRACTS.md",
    "docs/中文说明.md",
    "a/b-c_d/e.f.txt",
    ".env.example",
)

INVALID = (
    "",
    "/etc/passwd",
    "/",
    "../secrets.env",
    "app/../../etc/passwd",
    "app/./main.py",
    "app//main.py",
    "app\\main.py",
    "C:\\Windows\\system32",
    "c:/temp/x.txt",
    "app/main.py/",
    " app/main.py",
    "app/main.py ",
    "app/\x00main.py",
)


@pytest.mark.parametrize("path", VALID)
def test_valid_relative_paths(path: str) -> None:
    assert validate_posix_relative_path(path) == path


@pytest.mark.parametrize("path", INVALID)
def test_invalid_relative_paths(path: str) -> None:
    with pytest.raises((ValueError, ValidationError)):
        validate_posix_relative_path(path)


def test_file_entry_enforces_path_invariant() -> None:
    with pytest.raises(ValidationError):
        FileEntry(path="/abs/path.py", size_bytes=1, is_text=True)


def test_file_entry_extension_normalisation() -> None:
    entry = FileEntry(path="Makefile", size_bytes=1, is_text=True, extension="TF")
    assert entry.extension == ".tf"


def test_eligible_file_cannot_declare_exclusion() -> None:
    from app.domain.enums import ExcludedReason

    with pytest.raises(ValidationError):
        FileEntry(
            path="a.py",
            size_bytes=1,
            is_text=True,
            eligible=True,
            excluded_reason=ExcludedReason.BINARY,
        )


def test_ineligible_file_must_declare_reason() -> None:
    with pytest.raises(ValidationError):
        FileEntry(path="a.png", size_bytes=1, is_text=False, eligible=False)


def test_binary_file_cannot_declare_encoding() -> None:
    from app.domain.enums import ExcludedReason

    with pytest.raises(ValidationError):
        FileEntry(
            path="a.png",
            size_bytes=1,
            is_text=False,
            encoding="utf-8",
            eligible=False,
            excluded_reason=ExcludedReason.BINARY,
        )
