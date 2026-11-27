"""Placeholder / environment-reference / entropy policy."""

from __future__ import annotations

import pytest

from app.domain.scanners.security.placeholders import (
    has_letter_and_digit,
    is_env_reference,
    is_literal_secret,
    is_placeholder,
    looks_like_expression,
    mask_span,
    shannon_entropy,
    strip_literal,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "null",
        "None",
        "true",
        "password",
        "secret",
        "token",
        "changeme",
        "change_me",
        "your_api_key",
        "your-token",
        "xxxxxxxxxxxxxxxx",
        "****************",
        "<your-key>",
        "${OPENAI_API_KEY}",
        "{{ secrets.OPENAI_KEY }}",
        "%DB_PASSWORD%",
        "$GITHUB_TOKEN",
        "[vault]",
        "os.getenv('OPENAI_API_KEY')",
        "process.env.GITHUB_TOKEN",
        'System.getenv("DB_PASSWORD")',
        "getpass.getpass()",
        "example-key",
        "sample-token",
        "dummy-secret",
        "REDACTED",
    ],
)
def test_placeholders_and_references_are_rejected(value: str) -> None:
    assert is_placeholder(value) is True
    assert is_literal_secret(value, min_length=3, min_entropy=1.0) is False


@pytest.mark.parametrize(
    "value",
    [
        "AKIAQWERTYUIOPASDFGH",
        "sk-proj-Qw3Er5Ty7Ui1Op2As4Df6Gh8Jk0Lm3Nb5Vc7X",
        "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5",
        "hunter2secret",
        "S3cr3tPassw0rd",
    ],
)
def test_realistic_literals_are_accepted(value: str) -> None:
    assert is_placeholder(value) is False
    assert is_literal_secret(value, min_length=8, min_entropy=2.0) is True


def test_low_entropy_literals_are_rejected() -> None:
    assert shannon_entropy("aaaaaaaaaaaaaaaa") == 0.0
    assert is_literal_secret("aaaaaaaaaaaaaaaa", min_length=8, min_entropy=2.5) is False
    assert is_literal_secret("abc", min_length=8) is False


def test_types_and_calls_are_not_literals() -> None:
    assert looks_like_expression("settings.secret") is True
    assert looks_like_expression("get_password()") is True
    assert looks_like_expression("settings.DB_PASSWORD") is True
    assert looks_like_expression("DB_PASSWORD") is True
    assert looks_like_expression("hunter2secret") is False
    assert looks_like_expression("secret_str") is False


def test_env_reference_detection() -> None:
    assert is_env_reference("${DB_PASSWORD}") is True
    assert is_env_reference("os.environ['DB_PASSWORD']") is True
    assert is_env_reference("<password>") is True
    assert is_env_reference("hunter2secret") is False


def test_strip_literal_removes_quotes_and_punctuation() -> None:
    assert strip_literal('"value"') == "value"
    assert strip_literal("'value',") == "value"
    assert strip_literal("value;") == "value"
    assert strip_literal("plain") == "plain"


def test_letter_and_digit_helper() -> None:
    assert has_letter_and_digit("abc123") is True
    assert has_letter_and_digit("abcdef") is False
    assert has_letter_and_digit("123456") is False


def test_mask_span_never_returns_the_secret() -> None:
    line = 'TOKEN = "abcdef0123456789"'
    masked = mask_span(line, line.index("abcdef"), line.index("abcdef") + 16)
    assert "abcdef0123456789" not in masked
    assert "<REDACTED>" in masked
    assert "TOKEN" in masked
