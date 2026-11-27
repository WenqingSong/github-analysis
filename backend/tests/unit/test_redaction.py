"""Redaction guarantees: no raw secret may enter logs or domain objects."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.logging import redact_text
from app.domain.models import Evidence


def test_redacts_github_tokens() -> None:
    text = "token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 leaked"
    assert "ghp_" not in redact_text(text)


def test_redacts_aws_access_keys() -> None:
    assert "AKIAIOSFODNN7EXAMPLE" not in redact_text("key AKIAIOSFODNN7EXAMPLE here")


def test_redacts_private_key_blocks() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    assert "MIIEow" not in redact_text(pem)


def test_keeps_key_names_for_assignment_patterns() -> None:
    scrubbed = redact_text("DB_PASSWORD=hunter2supersecret")
    assert "hunter2supersecret" not in scrubbed
    assert "DB_PASSWORD" in scrubbed


def test_preserves_plain_text() -> None:
    text = "README.md is missing"
    assert redact_text(text) == text
    assert redact_text("") == ""


def test_evidence_is_always_redacted() -> None:
    payload = {
        "file_path": "app/config.py",
        "start_line": 3,
        "end_line": 3,
        "snippet": "API_KEY=<REDACTED>",
        "redacted": False,
    }
    with pytest.raises(ValidationError):
        Evidence(**payload)


def test_evidence_rejects_raw_secret_fields() -> None:
    with pytest.raises(ValidationError):
        Evidence(file_path=".env", start_line=1, raw_secret="abc")


def test_evidence_line_contract() -> None:
    with pytest.raises(ValidationError):
        Evidence(file_path="a.py", end_line=2)
    with pytest.raises(ValidationError):
        Evidence(file_path="a.py", start_line=5, end_line=2)
    with pytest.raises(ValidationError):
        Evidence(file_path="a.py", snippet="no line")
