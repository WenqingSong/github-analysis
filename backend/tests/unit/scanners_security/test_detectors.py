"""Custom credential detectors (SEC-001 … SEC-009) and their context policy."""

from __future__ import annotations

import pytest

from app.domain.enums import Confidence, Severity
from app.domain.scanners.security.detectors import build_context, detect_candidates
from tests.unit.scanners_security.support import (
    AWS_ACCESS_KEY,
    AWS_SECRET_KEY,
    BEARER_TOKEN,
    DB_PASSWORD,
    DB_URI_PASSWORD,
    GITHUB_TOKEN,
    OPENAI_KEY,
    OPENAI_LEGACY_KEY,
    PRIVATE_KEY_BODY,
    PRIVATE_KEY_FILE,
    REDACTOR,
    TENCENT_ID,
)

pytestmark = pytest.mark.unit

GITHUB_FINE_GRAINED = "github_pat_" + ("aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5" * 3)[:82]


def candidates(text: str, path: str = "app/settings.py"):
    return detect_candidates(build_context(path, text), REDACTOR)


def rules(text: str, path: str = "app/settings.py") -> list[str]:
    return [candidate.rule_id for candidate in candidates(text, path)]


# ---------------------------------------------------------------------------
# Positive detection
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "line",
    [
        f'OPENAI_API_KEY = "{OPENAI_KEY}"',
        f'OPENAI_API_KEY = "{OPENAI_LEGACY_KEY}"',
        f'client = OpenAI(api_key="{OPENAI_KEY}")',
        f'{{"openai_api_key": "{OPENAI_KEY}"}}',
    ],
)
def test_sec_001_openai_key(line: str) -> None:
    assert "SEC-001" in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        f'TENCENTCLOUD_SECRET_ID = "{TENCENT_ID}"',
        f"export TENCENT_SECRET_ID={TENCENT_ID}",
        f'{{"secretId": "{TENCENT_ID}"}}',
    ],
)
def test_sec_002_tencent_secret_id(line: str) -> None:
    assert "SEC-002" in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"',
        f"aws_access_key_id={AWS_ACCESS_KEY}",
        '{"accessKeyId": "ASIAQWERTYUIOPASDFGH"}',
        f'AWS_SECRET_ACCESS_KEY = "{AWS_SECRET_KEY}"',
        f'"aws_secret_access_key": "{AWS_SECRET_KEY}"',
    ],
)
def test_sec_003_aws_credentials(line: str) -> None:
    assert "SEC-003" in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        f'GITHUB_TOKEN = "{GITHUB_TOKEN}"',
        'token: "gho_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"',
        'secret = "ghs_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"',
        f'GITHUB_PAT = "{GITHUB_FINE_GRAINED}"',
    ],
)
def test_sec_004_github_tokens(line: str) -> None:
    assert "SEC-004" in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        f'headers = {{"Authorization": "Bearer {BEARER_TOKEN}"}}',
        f'bearer_token = "{BEARER_TOKEN}"',
        f"AUTH=Bearer {BEARER_TOKEN}",
    ],
)
def test_sec_005_bearer_token(line: str) -> None:
    assert "SEC-005" in rules(line)


def test_sec_006_private_key() -> None:
    found = candidates(PRIVATE_KEY_FILE)
    assert [candidate.rule_id for candidate in found] == ["SEC-006"]
    assert found[0].severity is Severity.CRITICAL
    assert PRIVATE_KEY_BODY[:32] not in found[0].snippet


def test_sec_006_openssh_private_key() -> None:
    text = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{PRIVATE_KEY_BODY}\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )
    assert "SEC-006" in rules(text)


@pytest.mark.parametrize(
    "line",
    [
        f'DB_PASSWORD = "{DB_PASSWORD}"',
        f"POSTGRES_PASSWORD: {DB_PASSWORD}",
        f'"db_password": "{DB_PASSWORD}"',
        f"spring.datasource.password={DB_URI_PASSWORD}",
        f"MYSQL_ROOT_PASSWORD={DB_URI_PASSWORD}",
    ],
)
def test_sec_008_plaintext_db_password(line: str) -> None:
    assert "SEC-008" in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        f'DATABASE_URL = "postgresql://app:{DB_URI_PASSWORD}@db.internal:5432/app"',
        f'DATABASE_URL = "mysql://app:{DB_URI_PASSWORD}@db.internal/app"',
        f'MONGO_URL = "mongodb+srv://app:{DB_URI_PASSWORD}@cluster.example.net/db"',
        f'CACHE_URL = "redis://:{DB_URI_PASSWORD}@cache.internal:6379/0"',
        f'DATABASE_URL = "postgresql://db.internal/app?password={DB_URI_PASSWORD}"',
        f'url = "mssql://sa:{DB_URI_PASSWORD}@sql.internal/master"',
    ],
)
def test_sec_009_database_connection_strings(line: str) -> None:
    assert "SEC-009" in rules(line)


def test_two_distinct_secrets_on_one_line_are_both_reported() -> None:
    line = f'a = "{AWS_ACCESS_KEY}"; b = "{GITHUB_TOKEN}"'
    assert rules(line) == ["SEC-003", "SEC-004"]


def test_two_database_uris_with_different_passwords_are_distinct() -> None:
    text = (
        'PRIMARY = "postgresql://app:FirstSecret123@db1/app"\n'
        'REPLICA = "postgresql://app:SecondSecret456@db2/app"\n'
    )
    found = candidates(text)
    assert len(found) == 2
    assert found[0].secret_hash != found[1].secret_hash


# ---------------------------------------------------------------------------
# Negative detection (placeholders / references / not credentials)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "line",
    [
        'OPENAI_API_KEY = "sk-xxxxxxxxxxxxxxxxxxxxxxxx"',
        'OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")',
        'OPENAI_API_KEY = "${OPENAI_API_KEY}"',
        'OPENAI_API_KEY = "<your-openai-key>"',
        'OPENAI_API_KEY = "sk-proj-your-key-here"',
        "pattern = re.compile(r'^sk-[A-Za-z0-9]{20,}$')",
        "OPENAI_API_KEY =",
    ],
)
def test_sec_001_rejects_non_credentials(line: str) -> None:
    assert "SEC-001" not in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        'TENCENT_SECRET_ID = "AKID"',
        'TENCENT_SECRET_ID = "${TENCENT_SECRET_ID}"',
        'TENCENT_SECRET_ID = "AKIDxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
        'TENCENT_SECRET_ID = "<secret-id>"',
    ],
)
def test_sec_002_rejects_non_credentials(line: str) -> None:
    assert "SEC-002" not in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
        'AWS_ACCESS_KEY_ID = "${AWS_ACCESS_KEY_ID}"',
        'AWS_ACCESS_KEY_ID = "AKIAxxxx"',
        'AWS_SECRET_ACCESS_KEY = "${AWS_SECRET_ACCESS_KEY}"',
        'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
    ],
)
def test_sec_003_rejects_non_credentials(line: str) -> None:
    assert "SEC-003" not in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        'GITHUB_TOKEN = "ghp_short"',
        'GITHUB_TOKEN = "${GITHUB_TOKEN}"',
        'GITHUB_TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
        'GITHUB_TOKEN = "<your-token>"',
    ],
)
def test_sec_004_rejects_non_credentials(line: str) -> None:
    assert "SEC-004" not in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        'Authorization = "Bearer <token>"',
        'Authorization = "Bearer ${ACCESS_TOKEN}"',
        "Authorization = Bearer",
        'Authorization = "Bearer YOUR_TOKEN_HERE"',
    ],
)
def test_sec_005_rejects_non_credentials(line: str) -> None:
    assert "SEC-005" not in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\n-----END PUBLIC KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\n<your-key>\n-----END PRIVATE KEY-----",
        "-----BEGIN CERTIFICATE-----\nMIIEow\n-----END CERTIFICATE-----",
    ],
)
def test_sec_006_rejects_non_keys(line: str) -> None:
    assert "SEC-006" not in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        'DB_PASSWORD = ""',
        'DB_PASSWORD = "${DB_PASSWORD}"',
        'DB_PASSWORD = os.getenv("DB_PASSWORD")',
        'DB_PASSWORD = "changeme"',
        'DB_PASSWORD = "your-password"',
        "DB_PASSWORD = getpass.getpass()",
        'password = request.form["password"]',
        'password = "hunter2secret"',
        "DB_PASSWORD = DB_PASSWORD",
        'DATABASE_PASSWORD = "***"',
    ],
)
def test_sec_008_rejects_non_credentials(line: str) -> None:
    assert "SEC-008" not in rules(line)


@pytest.mark.parametrize(
    "line",
    [
        'DATABASE_URL = "postgresql://app:${DB_PASSWORD}@db.internal/app"',
        'DATABASE_URL = "postgresql://app:<password>@db.internal/app"',
        'DATABASE_URL = "postgresql://app:password@db.internal/app"',
        'DATABASE_URL = "postgresql://db.internal/app?password=${DB_PASSWORD}"',
        'url = "?password=S3cr3tPassw0rd"',
    ],
)
def test_sec_009_rejects_non_credentials(line: str) -> None:
    assert "SEC-009" not in rules(line)


# ---------------------------------------------------------------------------
# Context: detected everywhere, confidence lowered for low-signal paths
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    [
        "app/settings.py",
        "tests/fixtures/auth.py",
        "docs/authentication.md",
        "examples/demo.py",
        ".env.example",
    ],
)
def test_credentials_are_never_ignored_by_path(path: str) -> None:
    found = candidates(f'OPENAI_API_KEY = "{OPENAI_KEY}"', path)
    assert [candidate.rule_id for candidate in found] == ["SEC-001"]
    assert found[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "path",
    ["tests/fixtures/auth.py", "docs/authentication.md", "examples/demo.py", ".env.example"],
)
def test_low_signal_paths_lower_confidence_only(path: str) -> None:
    found = candidates(f'OPENAI_API_KEY = "{OPENAI_KEY}"', path)
    assert found[0].confidence is Confidence.MEDIUM


def test_production_source_keeps_high_confidence() -> None:
    found = candidates(f'OPENAI_API_KEY = "{OPENAI_KEY}"', "app/settings.py")
    assert found[0].confidence is Confidence.HIGH


# ---------------------------------------------------------------------------
# Evidence hygiene
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("line", "secret"),
    [
        (f'OPENAI_API_KEY = "{OPENAI_KEY}"', OPENAI_KEY),
        (f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"', AWS_ACCESS_KEY),
        (f'AWS_SECRET_ACCESS_KEY = "{AWS_SECRET_KEY}"', AWS_SECRET_KEY),
        (f'GITHUB_TOKEN = "{GITHUB_TOKEN}"', GITHUB_TOKEN),
        (f'TENCENT_SECRET_ID = "{TENCENT_ID}"', TENCENT_ID),
        (f'AUTH = "Bearer {BEARER_TOKEN}"', BEARER_TOKEN),
        (f'DB_PASSWORD = "{DB_PASSWORD}"', DB_PASSWORD),
        (
            f'DATABASE_URL = "postgresql://app:{DB_URI_PASSWORD}@db.internal/app"',
            DB_URI_PASSWORD,
        ),
    ],
)
def test_snippets_never_contain_the_secret(line: str, secret: str) -> None:
    found = candidates(line)
    assert found
    for candidate in found:
        assert secret not in candidate.snippet
        assert "<REDACTED>" in candidate.snippet


def test_private_key_snippet_hides_the_body() -> None:
    found = candidates(PRIVATE_KEY_FILE)
    snippet = found[0].snippet
    assert "BEGIN RSA PRIVATE KEY" in snippet
    assert PRIVATE_KEY_BODY[:48] not in snippet
    assert "[redacted private key body]" in snippet


def test_secret_hash_is_deterministic_and_sensitive() -> None:
    first = candidates(f'A = "{AWS_ACCESS_KEY}"')[0]
    second = candidates(f'B = "{AWS_ACCESS_KEY}"')[0]
    other = candidates(f'A = "{GITHUB_TOKEN}"')[0]
    assert first.secret_hash == second.secret_hash
    assert first.secret_hash != other.secret_hash
    assert len(first.secret_hash) == 32


def test_documented_placeholders_generate_no_candidates() -> None:
    documentation = """
    # Configuration
    OPENAI_API_KEY=<your-openai-api-key>
    AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}
    DATABASE_URL=postgresql://user:password@localhost:5432/app
    DB_PASSWORD=changeme
    """
    assert candidates(documentation, "README.md") == []


@pytest.mark.parametrize(
    "line",
    [
        f'DB_PASSWORD="{DB_PASSWORD}"',
        f"DB_PASSWORD: '{DB_PASSWORD}'",
        f'export DB_PASSWORD="{DB_PASSWORD}"',
        f'{{"db": {{"password": "{DB_PASSWORD}"}}}}',
        f"database.password = '{DB_PASSWORD}'",
    ],
)
def test_sec_008_quoted_and_shell_forms(line: str) -> None:
    assert "SEC-008" in rules(line)


def test_sec_005_is_case_insensitive() -> None:
    assert "SEC-005" in rules(f"authorization: bearer {BEARER_TOKEN}")


def test_sec_003_json_escaped_configuration() -> None:
    line = '{"aws": {"access_key_id": "AKIAQWERTYUIOPASDFGH"}}'
    assert "SEC-003" in rules(line)
