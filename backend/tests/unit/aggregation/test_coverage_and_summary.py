"""Report level coverage merging and risk statistics."""

from __future__ import annotations

from decimal import Decimal

import pytest

from app.domain.enums import (
    Confidence,
    CoverageStatus,
    EngineStatus,
    RiskCategory,
    Severity,
)
from app.domain.models.scanning import CoverageContribution
from app.domain.rules.aggregation import DefaultRiskAggregator
from tests.factories import make_scan_policy, make_scanner_result
from tests.unit.aggregation.support import aggregate, evidence_at, risk, scanner


def test_coverage_uses_the_worst_scanner_and_never_sums_file_counts() -> None:
    full = scanner(RiskCategory.COMPLETENESS, scanner_id="completeness", excluded=2)
    partial = scanner(
        RiskCategory.SECURITY,
        scanner_id="security",
        scanned=8,
        excluded=2,
        engine_statuses={"builtin": EngineStatus.OK, "gitleaks": EngineStatus.UNAVAILABLE},
    )

    coverage = aggregate([full, partial]).coverage

    assert coverage.total_files == 12
    assert coverage.eligible_files == 10
    assert coverage.scanned_files == 8
    assert coverage.unscanned_files == 2
    assert coverage.excluded_files == 2
    assert coverage.coverage_ratio == Decimal("0.8000")
    assert coverage.status is CoverageStatus.PARTIAL
    assert coverage.engine_statuses == {
        "builtin": EngineStatus.OK,
        "gitleaks": EngineStatus.UNAVAILABLE,
    }


def test_a_narrow_scanner_scope_does_not_make_the_report_partial() -> None:
    # A completeness scanner plans a handful of manifests; a secret scanner plans
    # every text file. Different scopes must not be read as "unscanned files".
    narrow = scanner(
        RiskCategory.COMPLETENESS, scanner_id="completeness", considered=5, scanned=5, excluded=2
    )
    wide = scanner(
        RiskCategory.SECURITY, scanner_id="security", considered=10, scanned=10, excluded=2
    )

    coverage = aggregate([narrow, wide]).coverage

    assert coverage.status is CoverageStatus.COMPLETE
    assert coverage.eligible_files == 10
    assert coverage.scanned_files == 10
    assert coverage.unscanned_files == 0
    assert coverage.excluded_files == 2
    assert coverage.total_files == 12


def test_a_hole_left_by_any_scanner_makes_the_report_partial() -> None:
    complete = scanner(RiskCategory.SECURITY, scanner_id="security", considered=10, scanned=10)
    with_hole = scanner(
        RiskCategory.COMPLETENESS, scanner_id="completeness", considered=6, scanned=4
    )

    coverage = aggregate([complete, with_hole]).coverage

    assert coverage.status is CoverageStatus.PARTIAL
    assert coverage.eligible_files == 10
    assert coverage.unscanned_files == 2
    assert coverage.scanned_files == 8
    assert coverage.coverage_ratio == Decimal("0.8000")


def test_coverage_marks_complete_only_when_every_scanner_finished() -> None:
    coverage = aggregate([scanner(category) for category in RiskCategory]).coverage

    assert coverage.status is CoverageStatus.COMPLETE
    assert coverage.scanned_files == coverage.eligible_files
    assert coverage.unscanned_files == 0
    assert coverage.coverage_ratio == Decimal("1.0000")


def test_skipped_reasons_are_not_double_counted() -> None:
    first = make_scanner_result(
        scanner_id="a",
        coverage=CoverageContribution(
            files_considered=10,
            files_scanned=10,
            files_excluded=2,
            skipped_reasons={"BINARY": 2},
            engine_statuses={"builtin": EngineStatus.OK},
        ),
    )
    second = make_scanner_result(
        scanner_id="b",
        category=RiskCategory.SECURITY,
        coverage=CoverageContribution(
            files_considered=10,
            files_scanned=9,
            files_unscanned=1,
            files_excluded=2,
            skipped_reasons={"BINARY": 2, "DECODE_FAILED": 1},
            engine_statuses={"builtin": EngineStatus.OK},
        ),
    )

    coverage = aggregate([first, second]).coverage

    assert coverage.skipped_reasons == {"BINARY": 2, "DECODE_FAILED": 1}


def test_empty_scan_never_looks_complete() -> None:
    coverage = aggregate([]).coverage

    assert coverage.status is CoverageStatus.FAILED
    assert coverage.eligible_files == 0
    assert coverage.coverage_ratio == Decimal("0")


def test_risk_summary_matches_findings_and_evidence() -> None:
    critical = risk(
        "SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_hash="d" * 16,
        occurrences=2,
        identity="critical",
        evidence=(evidence_at(".env", 4, evidence_hash="d" * 16),),
    )
    duplicate = risk(
        "SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_hash="d" * 16,
        occurrences=1,
        identity="critical-duplicate",
        evidence=(evidence_at(".env", 8, evidence_hash="d" * 16),),
    )
    medium = risk(
        "COMP-README-001",
        category=RiskCategory.COMPLETENESS,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        path="README.md",
        title="README missing",
    )
    info = risk(
        "PORT-LICENSE-001",
        category=RiskCategory.PORTABILITY,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        path="LICENSE",
        title="License header missing",
    )

    outcome = aggregate(
        [
            scanner(RiskCategory.SECURITY, [critical, duplicate], scanner_id="security"),
            scanner(RiskCategory.COMPLETENESS, [medium], scanner_id="completeness"),
            scanner(RiskCategory.PORTABILITY, [info], scanner_id="portability"),
        ]
    )
    summary = outcome.risk_summary

    assert summary.total_findings == len(outcome.findings) == 3
    assert summary.deduplicated_count == 1
    assert summary.by_severity[Severity.CRITICAL] == 1
    assert summary.by_severity[Severity.MEDIUM] == 1
    assert summary.by_severity[Severity.INFO] == 1
    assert summary.by_severity[Severity.HIGH] == 0
    assert summary.by_category[RiskCategory.SECURITY] == 1
    assert summary.by_category[RiskCategory.COMPLETENESS] == 1
    assert summary.by_category[RiskCategory.PORTABILITY] == 1
    assert summary.by_category[RiskCategory.PLATFORM] == 0
    assert summary.highest_severity is Severity.CRITICAL
    assert summary.critical_high_confidence_count == 1
    assert sum(summary.by_severity.values()) == summary.total_findings
    assert sum(summary.by_category.values()) == summary.total_findings

    security_finding = next(
        finding for finding in outcome.findings if finding.category is RiskCategory.SECURITY
    )
    assert security_finding.occurrence_count == 3
    assert len(security_finding.evidence) == 2
    assert security_finding.occurrence_count >= len(security_finding.evidence)


def test_scan_policy_rejects_impossible_file_counts() -> None:
    huge = scanner(RiskCategory.SECURITY, considered=50, scanned=50)
    policy = make_scan_policy(max_files=10)

    with pytest.raises(ValueError, match=r"policy\.max_files"):
        DefaultRiskAggregator().aggregate([huge], policy)
