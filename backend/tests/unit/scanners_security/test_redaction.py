"""HmacRedactor: HMAC identity and pattern based scrubbing."""

from __future__ import annotations

import pytest

from app.core.config import DEV_EVIDENCE_HMAC_KEY, Settings
from app.infrastructure.security.redactor import HmacRedactor
from tests.unit.scanners_security.support import (
    AWS_ACCESS_KEY,
    AWS_SECRET_KEY,
    BEARER_TOKEN,
    DB_PASSWORD,
    DB_URI_PASSWORD,
    GITHUB_TOKEN,
    OPENAI_KEY,
    PRIVATE_KEY_BODY,
    PRIVATE_KEY_FILE,
    TENCENT_ID,
)

pytestmark = pytest.mark.unit


def test_hash_is_deterministic_and_fixed_length() -> None:
    redactor = HmacRedactor("key-a")
    first = redactor.hash_secret("value")
    assert first == redactor.hash_secret("value")
    assert len(first) == 32
    assert all(character in "0123456789abcdef" for character in first)
    assert first != redactor.hash_secret("other")


def test_hash_depends_on_the_key() -> None:
    assert HmacRedactor("key-a").hash_secret("value") != HmacRedactor("key-b").hash_secret("value")


def test_hash_can_be_shortened_but_never_below_16() -> None:
    assert len(HmacRedactor("key", hash_length=16).hash_secret("value")) == 16
    assert len(HmacRedactor("key", hash_length=4).hash_secret("value")) == 16


def test_empty_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        HmacRedactor("")
    with pytest.raises(ValueError):
        HmacRedactor(b"")


def test_settings_factory_uses_the_configured_key() -> None:
    settings = Settings(_env_file=None, app_env="test", evidence_hmac_key="explicit-key")
    custom = HmacRedactor.from_settings(settings)
    dev = HmacRedactor(DEV_EVIDENCE_HMAC_KEY)
    assert custom.hash_secret("value") != dev.hash_secret("value")


def test_repr_does_not_expose_the_key() -> None:
    text = repr(HmacRedactor("super-secret-hmac-key"))
    assert "super-secret-hmac-key" not in text


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"AWS_ACCESS_KEY_ID={AWS_ACCESS_KEY}", AWS_ACCESS_KEY),
        (f"secret_access_key={AWS_SECRET_KEY}", AWS_SECRET_KEY),
        (f"OPENAI_API_KEY={OPENAI_KEY}", OPENAI_KEY),
        (f"GITHUB_TOKEN={GITHUB_TOKEN}", GITHUB_TOKEN),
        (f"GITHUB_PAT=github_pat_{'aB3dE5fG7hJ9' * 7}", "github_pat_"),
        (f"TENCENT={TENCENT_ID}", TENCENT_ID),
        (f"Authorization: Bearer {BEARER_TOKEN}", BEARER_TOKEN),
        (f'DB_PASSWORD = "{DB_PASSWORD}"', DB_PASSWORD),
        (f'"db_password": "{DB_PASSWORD}"', DB_PASSWORD),
        (
            f'URL = "postgresql://app:{DB_URI_PASSWORD}@db.internal/app"',
            DB_URI_PASSWORD,
        ),
        (f"redis://:{DB_URI_PASSWORD}@cache:6379/0", DB_URI_PASSWORD),
        (PRIVATE_KEY_FILE, PRIVATE_KEY_BODY[:48]),
    ],
)
def test_redaction_removes_every_supported_secret(text: str, secret: str) -> None:
    scrubbed = HmacRedactor("key").redact(text)
    assert secret not in scrubbed
    assert "REDACTED" in scrubbed


def test_redaction_keeps_context_readable() -> None:
    scrubbed = HmacRedactor("key").redact(f"OPENAI_API_KEY={OPENAI_KEY}")
    assert "OPENAI_API_KEY" in scrubbed
    assert "<REDACTED>" in scrubbed


def test_redaction_is_idempotent() -> None:
    redactor = HmacRedactor("key")
    once = redactor.redact(f'DB_PASSWORD = "{DB_PASSWORD}"')
    assert redactor.redact(once) == once


def test_redaction_leaves_plain_text_untouched() -> None:
    redactor = HmacRedactor("key")
    assert redactor.redact("README.md is missing") == "README.md is missing"
    assert redactor.redact("") == ""


def test_private_key_body_is_fully_removed() -> None:
    scrubbed = HmacRedactor("key").redact(PRIVATE_KEY_FILE)
    assert "BEGIN RSA PRIVATE KEY" not in scrubbed
    assert PRIVATE_KEY_BODY[:32] not in scrubbed
