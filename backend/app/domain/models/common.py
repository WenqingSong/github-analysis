"""Shared value-object primitives: strict base model, IDs, time, paths, pages."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from decimal import Decimal
from math import ceil
from typing import Annotated, Generic, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    StringConstraints,
    model_validator,
)

UTC = timezone.utc

_T = TypeVar("_T")


class DomainModel(BaseModel):
    """Immutable, strict base for every public domain model."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        validate_assignment=False,
        use_enum_values=False,
        ser_json_timedelta="iso8601",
    )


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------
def _require_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware (UTC)")
    return value.astimezone(UTC)


def _serialize_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


#: Timezone-aware datetime, serialised as UTC ISO-8601 with a trailing ``Z``.
UtcDateTime = Annotated[
    datetime,
    AfterValidator(_require_aware),
    PlainSerializer(_serialize_utc, return_type=str, when_used="json"),
]


# ---------------------------------------------------------------------------
# Numbers
# ---------------------------------------------------------------------------
def _decimal_to_float(value: Decimal) -> float:
    return float(value)


#: Decimal stays exact in Python, but travels as a JSON number.
FixedDecimal = Annotated[
    Decimal,
    PlainSerializer(_decimal_to_float, return_type=float, when_used="json"),
]
NonNegativeDecimal = Annotated[FixedDecimal, Field(ge=Decimal("0"))]
UnitIntervalDecimal = Annotated[FixedDecimal, Field(ge=Decimal("0"), le=Decimal("1"))]
RatioDecimal = Annotated[FixedDecimal, Field(ge=Decimal("0"), le=Decimal("1"))]


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def validate_posix_relative_path(value: str) -> str:
    """Reject absolute paths, traversal, backslashes and control characters.

    The value must be a POSIX relative path with the archive root prefix already
    stripped. ``""`` is not a valid *file* path (directories may use ``""`` for
    the repository root, handled by :func:`validate_relative_dir_path`).
    """
    if not value:
        raise ValueError("path must not be empty")
    if value != value.strip():
        raise ValueError("path must not have leading or trailing whitespace")
    if "\x00" in value or any(ord(char) < 32 for char in value):
        raise ValueError("path must not contain control characters")
    if value.startswith("/"):
        raise ValueError("path must be relative, not absolute")
    if "\\" in value:
        raise ValueError("path must use POSIX separators")
    if _WINDOWS_DRIVE_RE.match(value):
        raise ValueError("path must not contain a drive letter")
    if value.endswith("/"):
        raise ValueError("path must not end with a separator")
    for segment in value.split("/"):
        if segment in {"", ".", ".."}:
            raise ValueError("path must not be empty, '.' or contain '..'")
    return value


def validate_relative_dir_path(value: str) -> str:
    """Same rules as :func:`validate_posix_relative_path` but ``""`` is allowed."""
    if value == "":
        return value
    return validate_posix_relative_path(value)


PosixRelativePath = Annotated[
    str,
    StringConstraints(min_length=1, max_length=1024),
    AfterValidator(validate_posix_relative_path),
]
RelativeDirPath = Annotated[
    str,
    StringConstraints(max_length=1024),
    AfterValidator(validate_relative_dir_path),
]

# ---------------------------------------------------------------------------
# Identifiers & hashes
# ---------------------------------------------------------------------------
CommitSha = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
#: Stable risk identity: 32 lowercase hex characters (see CONTRACTS.md §7).
FingerprintHex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
#: HMAC/SHA digest used to correlate redacted evidence without storing secrets.
EvidenceHash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{16,64}$")]
HttpsUrl = Annotated[str, StringConstraints(pattern=r"^https://[^\s]+$", max_length=2048)]
VersionString = Annotated[str, StringConstraints(pattern=r"^\d+\.\d+\.\d+$")]


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------
class Page(DomainModel, Generic[_T]):
    """Standard pagination envelope used by every list endpoint and store."""

    items: tuple[_T, ...]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=100)
    total_pages: int = Field(ge=0)

    @model_validator(mode="after")
    def _check_total_pages(self) -> Page[_T]:
        expected = ceil(self.total / self.page_size) if self.total else 0
        if self.total_pages != expected:
            raise ValueError(f"total_pages must be {expected} for total={self.total}")
        if len(self.items) > self.page_size:
            raise ValueError("items length cannot exceed page_size")
        return self

    @classmethod
    def build(cls, items: tuple[_T, ...], total: int, page: int, page_size: int) -> Page[_T]:
        total_pages = ceil(total / page_size) if total else 0
        return cls(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
        )


__all__ = [
    "UTC",
    "CommitSha",
    "DomainModel",
    "EvidenceHash",
    "FingerprintHex",
    "FixedDecimal",
    "HttpsUrl",
    "NonNegativeDecimal",
    "Page",
    "PosixRelativePath",
    "RatioDecimal",
    "RelativeDirPath",
    "Sha256Hex",
    "UnitIntervalDecimal",
    "UtcDateTime",
    "VersionString",
    "validate_posix_relative_path",
    "validate_relative_dir_path",
]
