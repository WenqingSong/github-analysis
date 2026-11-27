"""Shared fixtures for the security scanner unit tests.

Credential fixtures are synthetic and only verify recognition and redaction.
Provider-shaped values are generated from public seeds at test runtime.
"""

from __future__ import annotations

from base64 import b32encode, b64encode, urlsafe_b64encode
from collections.abc import Iterable, Sequence
from hashlib import sha256

from app.domain.enums import Confidence, ExcludedReason, Severity
from app.domain.models.risk import SecretMatch
from app.domain.models.scanning import RuleConfig, ScannerResult
from app.domain.scanners.security import SecurityScanner
from app.domain.scanners.security.dedup import EngineHit
from app.domain.scanners.security.detectors import build_context, detect_candidates
from app.domain.scanners.security.findings import FindingAccumulator
from app.domain.scanners.security.rules import rule_spec
from app.infrastructure.security.redactor import HmacRedactor
from tests.factories import (
    make_file_entry,
    make_inventory,
    make_rule_config,
    make_scan_context,
)
from tests.fakes import FakeSecretEngine, InMemoryFileReader

HMAC_KEY = "be04-test-only-hmac-key"
REDACTOR = HmacRedactor(HMAC_KEY)


def _fixture_bytes(kind: str) -> bytes:
    return sha256(f"RepoLens credential test fixture: {kind}".encode()).digest()


AWS_ACCESS_KEY = "AKIA" + b32encode(_fixture_bytes("aws-id")).decode("ascii")[:16]
AWS_SECRET_KEY = b64encode(_fixture_bytes("aws-secret")).decode("ascii")[:40]
OPENAI_KEY = "sk-proj-" + urlsafe_b64encode(_fixture_bytes("ai-project")).decode("ascii").rstrip(
    "="
)
OPENAI_LEGACY_KEY = "sk-" + _fixture_bytes("ai-legacy").hex()[:48]
GITHUB_TOKEN = "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
TENCENT_ID = "AKID" + _fixture_bytes("tencent-id").hex()[:32]
BEARER_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"
DB_PASSWORD = "hunter2secret"
DB_URI_PASSWORD = "S3cr3tPassw0rd"
PRIVATE_KEY_BODY = (
    "MIIEowIBAAKCAQEA1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6A7B8C9D0E"
    "1F2G3H4I5J6K7L8M9N0O1P2Q3R4S5T6U7V8W9X0Y1Z2a3b4c5d6e7f8g9h0i1j2k3l4m5n6o7p8"
)
PRIVATE_KEY_FILE = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    f"{PRIVATE_KEY_BODY[:64]}\n"
    f"{PRIVATE_KEY_BODY[64:]}\n"
    "-----END RSA PRIVATE KEY-----\n"
)
ALL_TEST_SECRETS: tuple[str, ...] = (
    AWS_ACCESS_KEY,
    AWS_SECRET_KEY,
    OPENAI_KEY,
    OPENAI_LEGACY_KEY,
    GITHUB_TOKEN,
    TENCENT_ID,
    BEARER_TOKEN,
    DB_PASSWORD,
    DB_URI_PASSWORD,
    PRIVATE_KEY_BODY,
)


def make_context(
    files: dict[str, str],
    *,
    excluded: Iterable[str] = (),
    reader: InMemoryFileReader | None = None,
    rule_config: RuleConfig | None = None,
    deadline_seconds: float = 60.0,
    reader_options: dict | None = None,
):
    entries = [
        make_file_entry(
            path,
            size_bytes=len(text),
            line_count=max(1, len(text.splitlines())),
        )
        for path, text in files.items()
    ]
    for path in sorted(set(excluded)):
        entries.append(
            make_file_entry(
                path,
                size_bytes=8,
                extension=".bin",
                is_text=False,
                eligible=False,
                excluded_reason=ExcludedReason.BINARY,
            )
        )
    inventory = make_inventory(entries)
    resolved_reader = reader or InMemoryFileReader(files, **(reader_options or {}))
    return make_scan_context(
        inventory=inventory,
        reader=resolved_reader,
        rule_config=rule_config or make_rule_config(),
        deadline_seconds=deadline_seconds,
    )


def scan(
    files: dict[str, str],
    *,
    engine: FakeSecretEngine | None = None,
    excluded: Iterable[str] = (),
    rule_config: RuleConfig | None = None,
    deadline_seconds: float = 60.0,
    reader_options: dict | None = None,
    scanner: SecurityScanner | None = None,
) -> ScannerResult:
    context = make_context(
        files,
        excluded=excluded,
        rule_config=rule_config,
        deadline_seconds=deadline_seconds,
        reader_options=reader_options,
    )
    resolved = scanner or SecurityScanner(engine or FakeSecretEngine(), REDACTOR)
    return resolved.scan(context)


def fake_match(
    path: str = "app/config.py",
    *,
    line: int = 1,
    rule_id: str = "gitleaks.aws-access-token",
    secret: str = AWS_ACCESS_KEY,
    snippet: str = 'AWS_ACCESS_KEY_ID = "<REDACTED>"',
) -> SecretMatch:
    return SecretMatch(
        engine_id="fake-gitleaks",
        rule_id=rule_id,
        path=path,
        line=line,
        secret_hash=REDACTOR.hash_secret(secret),
        snippet=snippet,
        entropy=4.1,
    )


def accumulator_for(
    line: str,
    path: str = "app/config.py",
    *,
    index: int = 0,
) -> FindingAccumulator:
    candidate = detect_candidates(build_context(path, line), REDACTOR)[index]
    spec = rule_spec(candidate.rule_id)
    accumulator = FindingAccumulator.for_secret(
        spec,
        path=path,
        secret_hash=candidate.secret_hash,
        severity=candidate.severity,
        confidence=candidate.confidence,
    )
    accumulator.add_source(spec.source)
    accumulator.add_evidence(
        path=path,
        start_line=candidate.start_line,
        end_line=candidate.end_line,
        snippet=candidate.snippet,
        evidence_hash=candidate.secret_hash,
    )
    return accumulator


def engine_hit(
    *,
    path: str = "app/config.py",
    line: int = 1,
    rule_id: str = "aws-access-token",
    family: str = "aws-access-token",
    secret: str = AWS_ACCESS_KEY,
    snippet: str = "<REDACTED> (aws-access-token)",
    severity: Severity = Severity.CRITICAL,
    confidence: Confidence = Confidence.HIGH,
    entropy: float | None = 4.1,
) -> EngineHit:
    return EngineHit(
        rule_id=rule_id,
        family=family,
        path=path,
        start_line=line,
        end_line=line,
        secret_hash=REDACTOR.hash_secret(secret),
        snippet=snippet,
        severity=severity,
        confidence=confidence,
        entropy=entropy,
    )


def leaked(result: ScannerResult) -> list[str]:
    """Return the synthetic secrets still present in the serialised result."""
    payload = result.model_dump_json()
    return [secret for secret in ALL_TEST_SECRETS if secret in payload]


def paths(result: ScannerResult) -> Sequence[str]:
    return [finding.evidence[0].file_path or "" for finding in result.findings]


__all__ = [
    "ALL_TEST_SECRETS",
    "AWS_ACCESS_KEY",
    "AWS_SECRET_KEY",
    "BEARER_TOKEN",
    "DB_PASSWORD",
    "DB_URI_PASSWORD",
    "GITHUB_TOKEN",
    "HMAC_KEY",
    "OPENAI_KEY",
    "OPENAI_LEGACY_KEY",
    "PRIVATE_KEY_BODY",
    "PRIVATE_KEY_FILE",
    "REDACTOR",
    "TENCENT_ID",
    "accumulator_for",
    "engine_hit",
    "fake_match",
    "leaked",
    "make_context",
    "paths",
    "scan",
]
