"""Scan task request/response DTOs.

The task *state* DTO is the domain ``ScanTask`` (single source of truth); only
the request body and the 202 acceptance payload are defined here.
"""

from __future__ import annotations

from urllib.parse import urlparse
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.errors import AppError, ErrorCode
from app.domain.enums import ScanStatus


class CreateScanRequest(BaseModel):
    """``POST /api/v1/scans`` body."""

    model_config = ConfigDict(extra="forbid")

    repository_url: str = Field(min_length=1, max_length=2048)
    force_rescan: bool = False

    @field_validator("repository_url")
    @classmethod
    def _validate_url_shape(cls, value: str) -> str:
        candidate = value.strip()
        parsed = urlparse(candidate)
        if parsed.scheme != "https":
            raise ValueError("repository_url must use https")
        if not parsed.hostname:
            raise ValueError("repository_url must have a hostname")
        segments = [segment for segment in parsed.path.split("/") if segment]
        if len(segments) != 2:
            raise ValueError("repository_url must be https://github.com/{owner}/{repository}")
        if parsed.hostname not in {"github.com", "www.github.com"}:
            raise AppError(ErrorCode.UNSUPPORTED_PROVIDER)
        return candidate


class ScanAcceptedData(BaseModel):
    """202 payload. A cache hit is reported later via ``GET /scans/{id}``."""

    model_config = ConfigDict(extra="forbid")

    task_id: UUID
    status: ScanStatus = ScanStatus.QUEUED
    progress: int = Field(default=0, ge=0, le=100)


__all__ = ["CreateScanRequest", "ScanAcceptedData"]
