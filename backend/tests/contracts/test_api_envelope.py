"""Acceptance tests 11 and 12: envelope shape and error code mapping."""

from __future__ import annotations

import uuid

from app.api.schemas.common import ApiEnvelope
from app.core.errors import HTTP_STATUS_BY_CODE, AppError, ErrorCode, http_status_for

REQUIRED_ERROR_CODES = {
    "INVALID_REPOSITORY_URL",
    "UNSUPPORTED_PROVIDER",
    "REPOSITORY_NOT_FOUND",
    "SCAN_NOT_FOUND",
    "REPORT_NOT_FOUND",
    "REPOSITORY_EMPTY",
    "REPOSITORY_TOO_LARGE",
    "UNSAFE_ARCHIVE",
    "GITHUB_RATE_LIMITED",
    "SCAN_QUEUE_FULL",
    "SCAN_TIMEOUT",
    "SNAPSHOT_DOWNLOAD_FAILED",
    "SCANNER_EXECUTION_FAILED",
    "AI_NOT_CONFIGURED",
    "AI_PROVIDER_FAILED",
    "INTERNAL_ERROR",
}


def test_success_envelope_shape() -> None:
    request_id = uuid.uuid4()
    envelope = ApiEnvelope[dict](data={"task_id": "x"}, request_id=request_id)
    payload = envelope.model_dump(mode="json")
    assert set(payload) == {"code", "message", "data", "request_id"}
    assert payload["code"] == "OK"
    assert payload["message"] == "success"
    assert payload["request_id"] == str(request_id)


def test_error_envelope_shape() -> None:
    envelope = ApiEnvelope[None](
        code=ErrorCode.REPOSITORY_NOT_FOUND.value,
        message="Repository does not exist or is inaccessible",
        data=None,
        request_id=uuid.uuid4(),
    )
    payload = envelope.model_dump(mode="json")
    assert payload["data"] is None
    assert payload["code"] == "REPOSITORY_NOT_FOUND"


def test_required_error_codes_exist() -> None:
    defined = {code.value for code in ErrorCode}
    assert defined >= REQUIRED_ERROR_CODES


def test_every_error_code_has_http_status() -> None:
    missing = [code for code in ErrorCode if code not in HTTP_STATUS_BY_CODE]
    assert missing == []
    assert all(status >= 400 for status in HTTP_STATUS_BY_CODE.values())


def test_business_errors_never_return_200() -> None:
    for code in ErrorCode:
        assert http_status_for(code) >= 400


def test_app_error_provides_status_and_repr() -> None:
    error = AppError(ErrorCode.SCAN_QUEUE_FULL)
    assert error.http_status == 429
    assert "SCAN_QUEUE_FULL" in repr(error)
    assert error.message


def test_custom_http_status_override() -> None:
    error = AppError(ErrorCode.INTERNAL_ERROR, http_status=503)
    assert error.http_status == 503
