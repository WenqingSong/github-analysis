"""Fingerprint determinism and cross-engine de-duplication."""

from __future__ import annotations

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.rules.canonical import (
    build_fingerprint,
    canonical_path,
    canonical_rule_family,
    normalized_evidence_identity,
)
from tests.factories import make_finding


def test_canonical_path_normalises() -> None:
    assert canonical_path("./app/main.py") == "app/main.py"
    assert canonical_path("app\\main.py") == "app/main.py"
    assert canonical_path("/app/main.py") == "app/main.py"
    assert canonical_path(None) == ""


def test_rule_family_strips_engine_prefixes() -> None:
    assert canonical_rule_family("gitleaks.aws-access-token") == "aws-access-token"
    assert canonical_rule_family("custom:SEC_AWS_KEY") == "sec-aws-key"
    assert canonical_rule_family("SEC-AWS-KEY") == "sec-aws-key"


def test_engine_agnostic_fingerprint() -> None:
    identity = normalized_evidence_identity(evidence_hash="a" * 16)
    from_gitleaks = build_fingerprint(
        category=RiskCategory.SECURITY,
        rule_family="gitleaks.aws-access-token",
        path=".env",
        evidence_identity=identity,
    )
    from_custom = build_fingerprint(
        category=RiskCategory.SECURITY,
        rule_family="AWS_ACCESS_TOKEN",
        path=".env",
        evidence_identity=identity,
    )
    assert from_gitleaks == from_custom
    assert len(from_gitleaks) == 32

    # A different family is a different rule: BE-04 owns the alias map that
    # maps custom rule ids onto the gitleaks family.
    other_family = build_fingerprint(
        category=RiskCategory.SECURITY,
        rule_family="SEC_AWS_ACCESS_TOKEN",
        path=".env",
        evidence_identity=identity,
    )
    assert other_family != from_gitleaks


def test_fingerprint_ignores_line_and_severity() -> None:
    first = make_finding(
        rule_id="SEC-001",
        category=RiskCategory.SECURITY,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_hash="b" * 16,
        path="config.py",
    )
    second = make_finding(
        rule_id="SEC-001",
        category=RiskCategory.SECURITY,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        evidence_hash="b" * 16,
        path="config.py",
    )
    assert first.fingerprint == second.fingerprint
    assert first.id != second.id


def test_fingerprint_is_stable_and_path_sensitive() -> None:
    identity = normalized_evidence_identity(normalized_snippet="api_key = <REDACTED>")
    a = build_fingerprint(
        category=RiskCategory.SECURITY,
        rule_family="SEC-001",
        path="a/.env",
        evidence_identity=identity,
    )
    b = build_fingerprint(
        category=RiskCategory.SECURITY,
        rule_family="SEC-001",
        path="b/.env",
        evidence_identity=identity,
    )
    assert a != b
    assert a == build_fingerprint(
        category=RiskCategory.SECURITY,
        rule_family="SEC-001",
        path="a/.env",
        evidence_identity=identity,
    )


def test_different_categories_differ() -> None:
    identity = normalized_evidence_identity(path="README.md")
    completeness = build_fingerprint(
        category=RiskCategory.COMPLETENESS,
        rule_family="COMP-001",
        path="README.md",
        evidence_identity=identity,
    )
    portability = build_fingerprint(
        category=RiskCategory.PORTABILITY,
        rule_family="COMP-001",
        path="README.md",
        evidence_identity=identity,
    )
    assert completeness != portability
