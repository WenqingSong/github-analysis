"""The aggregation outcome is the only input of the scoring engine."""

from __future__ import annotations

from decimal import Decimal

from app.domain.enums import (
    Confidence,
    CoverageStatus,
    FindingSource,
    RiskCategory,
    ScannerStatus,
    Severity,
)
from app.domain.models.aggregation import ScoreInput
from app.domain.scoring.engine import DefaultScoreEngine
from tests.unit.aggregation.support import aggregate, evidence_at, risk, scanner


def _score(outcome, applicability=None):
    return DefaultScoreEngine().score(
        ScoreInput(
            findings=outcome.findings,
            rule_results=outcome.rule_results,
            coverage=outcome.coverage,
            applicability=applicability or dict.fromkeys(RiskCategory, True),
        )
    )


def test_complete_scan_produces_a_ready_score() -> None:
    finding = risk(
        "COMP-README-001",
        category=RiskCategory.COMPLETENESS,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        path="README.md",
        title="README missing",
    )

    outcome = aggregate(
        [
            scanner(RiskCategory.COMPLETENESS, [finding], scanner_id="completeness"),
            scanner(RiskCategory.PLATFORM, scanner_id="platform"),
            scanner(RiskCategory.PORTABILITY, scanner_id="portability"),
            scanner(RiskCategory.SECURITY, scanner_id="security"),
        ]
    )
    score = _score(outcome)

    assert outcome.coverage.status is CoverageStatus.COMPLETE
    assert score.provisional is False
    assert score.final_score == 94
    assert score.deductions[0].finding_ids == (finding.id,)


def test_partial_scan_never_produces_an_official_score() -> None:
    finding = risk(
        "SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_hash="1" * 16,
        evidence=(evidence_at(".env", 3, evidence_hash="1" * 16),),
    )

    outcome = aggregate(
        [
            scanner(RiskCategory.SECURITY, [finding], scanner_id="security", scanned=7),
            scanner(RiskCategory.COMPLETENESS, scanner_id="completeness"),
        ]
    )
    score = _score(outcome)

    assert outcome.coverage.status is CoverageStatus.PARTIAL
    assert score.provisional is True
    assert score.final_score is None
    assert score.raw_score is None
    assert score.readiness_level.value == "UNKNOWN"
    assert score.security_gate_triggered is True


def test_all_scanners_failed_yields_failed_coverage_and_no_score() -> None:
    outcome = aggregate(
        [
            scanner(RiskCategory.SECURITY, scanner_id="security", status=ScannerStatus.failed),
            scanner(
                RiskCategory.COMPLETENESS, scanner_id="completeness", status=ScannerStatus.failed
            ),
        ]
    )
    score = _score(outcome)

    assert outcome.coverage.status is CoverageStatus.FAILED
    assert score.provisional is True
    assert score.final_score is None


def test_cross_engine_duplicate_risk_is_deducted_once() -> None:
    # Two independent security engines report the same secret: one risk, one
    # deduction, both sources retained and both ids traceable.
    from_gitleaks = risk(
        "gitleaks.aws-access-key",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_hash="9" * 16,
        identity="gitleaks",
        sources=(FindingSource.GITLEAKS,),
        evidence=(evidence_at(".env", 3, evidence_hash="9" * 16),),
    )
    from_custom = risk(
        "aws-access-key",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_hash="9" * 16,
        identity="custom",
        sources=(FindingSource.CUSTOM_RULE,),
        evidence=(evidence_at(".env", 3, evidence_hash="9" * 16),),
    )
    assert from_gitleaks.fingerprint == from_custom.fingerprint

    outcome = aggregate(
        [
            scanner(RiskCategory.SECURITY, [from_gitleaks], scanner_id="gitleaks"),
            scanner(RiskCategory.SECURITY, [from_custom], scanner_id="custom"),
            scanner(RiskCategory.COMPLETENESS, scanner_id="completeness"),
            scanner(RiskCategory.PLATFORM, scanner_id="platform"),
            scanner(RiskCategory.PORTABILITY, scanner_id="portability"),
        ]
    )
    score = _score(outcome)

    assert len(outcome.findings) == 1
    assert outcome.findings[0].sources == (FindingSource.GITLEAKS, FindingSource.CUSTOM_RULE)
    assert len(score.deductions) == 1
    assert score.deductions[0].occurrence_count == 1
    assert score.deductions[0].applied_deduction == Decimal("20.00")
    assert score.deductions[0].finding_ids == (outcome.findings[0].id,)
    assert outcome.finding_id_map[from_gitleaks.id] == outcome.findings[0].id
    assert outcome.finding_id_map[from_custom.id] == outcome.findings[0].id
    assert score.final_score == 94
