"""Unified application error hierarchy and error codes.

Every failure surfaced by the API must be an :class:`AppError` (or be converted
into one by the API layer) so that clients always receive the same envelope
shape and a stable machine readable ``code``.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Final

ErrorDetails = Mapping[str, str | int | float | bool]


class ErrorCode(StrEnum):
    """Stable error codes. Values are part of the public API contract."""

    # --- request / repository ------------------------------------------------
    INVALID_REQUEST = "INVALID_REQUEST"
    INVALID_REPOSITORY_URL = "INVALID_REPOSITORY_URL"
    UNSUPPORTED_PROVIDER = "UNSUPPORTED_PROVIDER"
    REPOSITORY_NOT_FOUND = "REPOSITORY_NOT_FOUND"
    REPOSITORY_EMPTY = "REPOSITORY_EMPTY"
    REPOSITORY_TOO_LARGE = "REPOSITORY_TOO_LARGE"
    UNSAFE_ARCHIVE = "UNSAFE_ARCHIVE"
    GITHUB_RATE_LIMITED = "GITHUB_RATE_LIMITED"
    SNAPSHOT_DOWNLOAD_FAILED = "SNAPSHOT_DOWNLOAD_FAILED"

    # --- scan task -----------------------------------------------------------
    SCAN_NOT_FOUND = "SCAN_NOT_FOUND"
    SCAN_QUEUE_FULL = "SCAN_QUEUE_FULL"
    SCAN_TIMEOUT = "SCAN_TIMEOUT"
    SCAN_INTERRUPTED = "SCAN_INTERRUPTED"
    SCAN_NOT_CANCELLABLE = "SCAN_NOT_CANCELLABLE"
    SCANNER_EXECUTION_FAILED = "SCANNER_EXECUTION_FAILED"

    # --- report --------------------------------------------------------------
    REPORT_NOT_FOUND = "REPORT_NOT_FOUND"
    FINDING_NOT_FOUND = "FINDING_NOT_FOUND"
    EXPORT_UNSUPPORTED = "EXPORT_UNSUPPORTED"

    # --- ai ------------------------------------------------------------------
    AI_NOT_CONFIGURED = "AI_NOT_CONFIGURED"
    AI_PROVIDER_FAILED = "AI_PROVIDER_FAILED"
    AI_RESPONSE_INVALID = "AI_RESPONSE_INVALID"

    # --- transport -----------------------------------------------------------
    NOT_FOUND = "NOT_FOUND"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    FORBIDDEN = "FORBIDDEN"
    INTERNAL_ERROR = "INTERNAL_ERROR"


#: HTTP status mapping. Business semantics never collapse into HTTP 200.
HTTP_STATUS_BY_CODE: Final[dict[ErrorCode, int]] = {
    ErrorCode.INVALID_REQUEST: 422,
    ErrorCode.INVALID_REPOSITORY_URL: 422,
    ErrorCode.UNSUPPORTED_PROVIDER: 422,
    ErrorCode.REPOSITORY_NOT_FOUND: 404,
    ErrorCode.REPOSITORY_EMPTY: 422,
    ErrorCode.REPOSITORY_TOO_LARGE: 413,
    ErrorCode.UNSAFE_ARCHIVE: 422,
    ErrorCode.GITHUB_RATE_LIMITED: 429,
    ErrorCode.SNAPSHOT_DOWNLOAD_FAILED: 502,
    ErrorCode.SCAN_NOT_FOUND: 404,
    ErrorCode.SCAN_QUEUE_FULL: 429,
    ErrorCode.SCAN_TIMEOUT: 504,
    ErrorCode.SCAN_INTERRUPTED: 500,
    ErrorCode.SCAN_NOT_CANCELLABLE: 409,
    ErrorCode.SCANNER_EXECUTION_FAILED: 500,
    ErrorCode.REPORT_NOT_FOUND: 404,
    ErrorCode.FINDING_NOT_FOUND: 404,
    ErrorCode.EXPORT_UNSUPPORTED: 422,
    ErrorCode.AI_NOT_CONFIGURED: 503,
    ErrorCode.AI_PROVIDER_FAILED: 502,
    ErrorCode.AI_RESPONSE_INVALID: 502,
    ErrorCode.NOT_FOUND: 404,
    ErrorCode.METHOD_NOT_ALLOWED: 405,
    ErrorCode.FORBIDDEN: 403,
    ErrorCode.INTERNAL_ERROR: 500,
}

#: Human readable defaults (English, client facing).
MESSAGE_BY_CODE: Final[dict[ErrorCode, str]] = {
    ErrorCode.INVALID_REQUEST: "Request payload is invalid",
    ErrorCode.INVALID_REPOSITORY_URL: "Repository URL is invalid",
    ErrorCode.UNSUPPORTED_PROVIDER: "Repository provider is not supported",
    ErrorCode.REPOSITORY_NOT_FOUND: "Repository does not exist or is inaccessible",
    ErrorCode.REPOSITORY_EMPTY: "Repository contains no scannable files",
    ErrorCode.REPOSITORY_TOO_LARGE: "Repository exceeds the configured size limits",
    ErrorCode.UNSAFE_ARCHIVE: "Repository archive failed safety validation",
    ErrorCode.GITHUB_RATE_LIMITED: "GitHub API rate limit exceeded",
    ErrorCode.SNAPSHOT_DOWNLOAD_FAILED: "Failed to download repository snapshot",
    ErrorCode.SCAN_NOT_FOUND: "Scan task does not exist",
    ErrorCode.SCAN_QUEUE_FULL: "Scan queue is full, retry later",
    ErrorCode.SCAN_TIMEOUT: "Scan task exceeded the configured timeout",
    ErrorCode.SCAN_INTERRUPTED: "Scan task was interrupted before completion",
    ErrorCode.SCAN_NOT_CANCELLABLE: "Scan task is already in a terminal state",
    ErrorCode.SCANNER_EXECUTION_FAILED: "A scanner failed while analysing the snapshot",
    ErrorCode.REPORT_NOT_FOUND: "Report does not exist",
    ErrorCode.FINDING_NOT_FOUND: "Finding does not exist in this report",
    ErrorCode.EXPORT_UNSUPPORTED: "Requested export format is not supported",
    ErrorCode.AI_NOT_CONFIGURED: "AI provider is not configured",
    ErrorCode.AI_PROVIDER_FAILED: "AI provider call failed",
    ErrorCode.AI_RESPONSE_INVALID: "AI provider response failed schema validation",
    ErrorCode.NOT_FOUND: "Resource not found",
    ErrorCode.METHOD_NOT_ALLOWED: "HTTP method not allowed",
    ErrorCode.FORBIDDEN: "Request is not permitted",
    ErrorCode.INTERNAL_ERROR: "Internal server error",
}


class AppError(Exception):
    """Base class for all business errors.

    ``details`` must never contain secrets, tokens or raw findings text.
    """

    code: ErrorCode = ErrorCode.INTERNAL_ERROR

    def __init__(
        self,
        code: ErrorCode | None = None,
        message: str | None = None,
        *,
        details: ErrorDetails | None = None,
        http_status: int | None = None,
    ) -> None:
        self.code = code or self.code
        self.message = message or MESSAGE_BY_CODE[self.code]
        self.details = dict(details) if details else {}
        self._http_status = http_status
        super().__init__(self.message)

    @property
    def http_status(self) -> int:
        if self._http_status is not None:
            return self._http_status
        return HTTP_STATUS_BY_CODE.get(self.code, 500)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code.value!r}, message={self.message!r})"


class ValidationAppError(AppError):
    code = ErrorCode.INVALID_REQUEST


class NotFoundAppError(AppError):
    code = ErrorCode.NOT_FOUND


class ConflictAppError(AppError):
    code = ErrorCode.SCAN_NOT_CANCELLABLE


class RateLimitedAppError(AppError):
    code = ErrorCode.GITHUB_RATE_LIMITED


class UpstreamAppError(AppError):
    code = ErrorCode.SNAPSHOT_DOWNLOAD_FAILED


class NotConfiguredAppError(AppError):
    code = ErrorCode.AI_NOT_CONFIGURED


class ForbiddenAppError(AppError):
    code = ErrorCode.FORBIDDEN


def http_status_for(code: ErrorCode) -> int:
    """Public helper so that adapters do not duplicate the mapping."""
    return HTTP_STATUS_BY_CODE.get(code, 500)


__all__ = [
    "HTTP_STATUS_BY_CODE",
    "MESSAGE_BY_CODE",
    "AppError",
    "ConflictAppError",
    "ErrorCode",
    "ErrorDetails",
    "ForbiddenAppError",
    "NotConfiguredAppError",
    "NotFoundAppError",
    "RateLimitedAppError",
    "UpstreamAppError",
    "ValidationAppError",
    "http_status_for",
]
