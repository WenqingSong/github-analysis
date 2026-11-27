"""Global risk aggregation: de-duplication, merging and identity mapping."""

from __future__ import annotations

import pytest

from app.domain.enums import (
    Confidence,
    FindingSource,
    RiskCategory,
    RuleStatus,
    ScannerStatus,
    Severity,
)
from app.domain.rules.aggregation import MAX_EVIDENCE_PER_FINDING
from tests.factories import make_rule_result
from tests.unit.aggregation.support import aggregate, evidence_at, risk, scanner


def test_zero_risk_scan_is_empty_but_complete() -> None:
    outcome = aggregate([scanner(category) for category in RiskCategory])

    assert outcome.findings == ()
    assert outcome.risk_summary.total_findings == 0
    assert outcome.risk_summary.highest_severity is None
    assert outcome.risk_summary.by_severity[Severity.CRITICAL] == 0
    assert outcome.risk_summary.by_category[RiskCategory.SECURITY] == 0
    assert outcome.deduplicated_count == 0
    assert outcome.finding_id_map == {}
    assert outcome.aggregator_version == "1.0.0"


def test_same_fingerprint_merges_evidence_occurrences_and_sources() -> None:
    first = risk(
        "SEC-AWS-KEY",
        evidence_hash="a" * 16,
        identity="line-5",
        evidence=(evidence_at(".env", 5, evidence_hash="a" * 16),),
        sources=(FindingSource.GITLEAKS,),
    )
    second = risk(
        "SEC-AWS-KEY",
        evidence_hash="a" * 16,
        identity="line-9",
        evidence=(evidence_at(".env", 9, evidence_hash="a" * 16),),
        sources=(FindingSource.CUSTOM_RULE,),
    )
    assert first.fingerprint == second.fingerprint
    assert first.id != second.id

    outcome = aggregate([scanner(RiskCategory.SECURITY, [first, second])])

    assert len(outcome.findings) == 1
    merged = outcome.findings[0]
    assert merged.fingerprint == first.fingerprint
    assert merged.occurrence_count == 2
    assert [item.start_line for item in merged.evidence] == [5, 9]
    assert merged.sources == (FindingSource.GITLEAKS, FindingSource.CUSTOM_RULE)
    assert merged.id in {first.id, second.id}
    assert outcome.deduplicated_count == 1
    assert outcome.finding_id_map == {first.id: merged.id, second.id: merged.id}


def test_different_rules_on_the_same_file_are_not_merged() -> None:
    first = risk("SEC-AWS-KEY", title="aws key", path="config.py")
    second = risk("SEC-PRIVATE-KEY", title="private key", path="config.py")

    outcome = aggregate([scanner(RiskCategory.SECURITY, [first, second])])

    assert len(outcome.findings) == 2
    assert {finding.rule_id for finding in outcome.findings} == {
        "SEC-AWS-KEY",
        "SEC-PRIVATE-KEY",
    }
    assert outcome.deduplicated_count == 0


def test_repeated_identical_finding_does_not_inflate_occurrences() -> None:
    item = risk("SEC-AWS-KEY", occurrences=1)

    outcome = aggregate([scanner(RiskCategory.SECURITY, [item, item])])

    assert len(outcome.findings) == 1
    merged = outcome.findings[0]
    assert merged.occurrence_count == 1
    assert len(merged.evidence) == 1
    assert outcome.deduplicated_count == 1
    assert outcome.finding_id_map == {item.id: merged.id}


def test_distinct_evidence_sets_accumulate_occurrences() -> None:
    first = risk(
        "SEC-AWS-KEY",
        evidence_hash="b" * 16,
        occurrences=2,
        identity="two-hits",
        evidence=(evidence_at(".env", 3, evidence_hash="b" * 16),),
    )
    second = risk(
        "SEC-AWS-KEY",
        evidence_hash="b" * 16,
        occurrences=3,
        identity="three-hits",
        evidence=(evidence_at(".env", 7, evidence_hash="b" * 16),),
    )

    outcome = aggregate([scanner(RiskCategory.SECURITY, [first, second])])

    assert len(outcome.findings) == 1
    assert outcome.findings[0].occurrence_count == 5
    assert len(outcome.findings[0].evidence) == 2


def test_overlapping_evidence_sets_are_not_double_counted() -> None:
    # One engine listed every hit, the other collapsed them into one location.
    complete = risk(
        "SEC-AWS-KEY",
        evidence_hash="f" * 16,
        occurrences=3,
        identity="complete",
        evidence=(
            evidence_at(".env", 5, evidence_hash="f" * 16),
            evidence_at(".env", 9, evidence_hash="f" * 16),
            evidence_at(".env", 12, evidence_hash="f" * 16),
        ),
    )
    collapsed = risk(
        "SEC-AWS-KEY",
        evidence_hash="f" * 16,
        occurrences=1,
        identity="collapsed",
        evidence=(evidence_at(".env", 9, evidence_hash="f" * 16),),
    )
    assert complete.fingerprint == collapsed.fingerprint

    merged = aggregate([scanner(RiskCategory.SECURITY, [complete, collapsed])]).findings[0]

    assert merged.occurrence_count == 3
    assert len(merged.evidence) == 3


def test_finding_id_map_resolves_every_input_id_to_a_surviving_finding() -> None:
    first = risk("SEC-AWS-KEY", evidence_hash="a2" * 8, identity="one")
    duplicate = risk("SEC-AWS-KEY", evidence_hash="a2" * 8, identity="two")
    separate = risk("SEC-PRIVATE-KEY", title="private key", identity="three")
    inputs = [first, duplicate, separate]

    outcome = aggregate([scanner(RiskCategory.SECURITY, inputs)])
    surviving = {finding.id for finding in outcome.findings}

    assert set(outcome.finding_id_map) == {finding.id for finding in inputs}
    assert set(outcome.finding_id_map.values()) <= surviving
    assert outcome.finding_id_map[first.id] == outcome.finding_id_map[duplicate.id]
    assert outcome.finding_id_map[separate.id] == separate.id


def test_duplicate_ids_for_different_risks_are_rejected() -> None:
    first = risk("SEC-AWS-KEY", title="aws key", identity="shared")
    second = risk("SEC-PRIVATE-KEY", title="private key", identity="shared")
    assert first.id == second.id
    assert first.fingerprint != second.fingerprint

    with pytest.raises(ValueError, match="ids must be unique"):
        aggregate([scanner(RiskCategory.SECURITY, [first, second])])


def test_one_fingerprint_cannot_span_two_categories() -> None:
    shared = "c" * 32
    security = risk("SEC-SHARED", fingerprint=shared, identity="security")
    completeness = risk(
        "COMP-SHARED",
        category=RiskCategory.COMPLETENESS,
        path="README.md",
        title="README missing",
        fingerprint=shared,
        identity="completeness",
    )

    with pytest.raises(ValueError, match="categories"):
        aggregate(
            [
                scanner(RiskCategory.SECURITY, [security]),
                scanner(RiskCategory.COMPLETENESS, [completeness]),
            ]
        )


def test_severity_and_confidence_conflicts_keep_the_observed_worst_pair() -> None:
    worst = risk(
        "SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        confidence=Confidence.LOW,
        identity="critical-low",
    )
    stronger = risk(
        "SEC-AWS-KEY",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        identity="high-high",
    )

    outcome = aggregate([scanner(RiskCategory.SECURITY, [worst, stronger])])

    merged = outcome.findings[0]
    # Worst severity wins, but its own confidence is kept: no engine ever claimed
    # a HIGH-confidence CRITICAL, so the security gate must not be escalated.
    assert merged.severity is Severity.CRITICAL
    assert merged.confidence is Confidence.LOW
    assert merged.id == worst.id


def test_confidence_conflict_resolves_to_the_highest_certainty() -> None:
    unsure = risk(
        "SEC-AWS-KEY",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        identity="high-medium",
    )
    sure = risk(
        "SEC-AWS-KEY",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        identity="high-high",
    )

    merged = aggregate([scanner(RiskCategory.SECURITY, [unsure, sure])]).findings[0]

    assert merged.severity is Severity.HIGH
    assert merged.confidence is Confidence.HIGH


def test_evidence_is_capped_but_occurrences_are_not_lost() -> None:
    hits = tuple(evidence_at("app/settings.py", line) for line in range(1, 26))
    finding = risk(
        "SEC-HARDCODED",
        occurrences=25,
        path="app/settings.py",
        evidence=hits,
    )

    merged = aggregate([scanner(RiskCategory.SECURITY, [finding])]).findings[0]

    assert len(merged.evidence) == MAX_EVIDENCE_PER_FINDING
    assert merged.occurrence_count == 25
    assert merged.occurrence_count >= len(merged.evidence)


def test_rule_results_are_preserved_once_per_rule() -> None:
    failing = make_rule_result(
        rule_id="COMP-README-001",
        category=RiskCategory.COMPLETENESS,
        status=RuleStatus.FAIL,
        message="README missing",
    )
    passing = make_rule_result(
        rule_id="COMP-README-001",
        category=RiskCategory.COMPLETENESS,
        status=RuleStatus.PASS,
    )
    other = make_rule_result(
        rule_id="COMP-LICENSE-001",
        category=RiskCategory.COMPLETENESS,
        status=RuleStatus.NOT_APPLICABLE,
    )

    outcome = aggregate(
        [
            scanner(RiskCategory.COMPLETENESS, rule_results=[failing, other], scanner_id="a"),
            scanner(RiskCategory.COMPLETENESS, rule_results=[passing], scanner_id="b"),
        ]
    )

    assert [rule.rule_id for rule in outcome.rule_results] == [
        "COMP-LICENSE-001",
        "COMP-README-001",
    ]
    by_id = {rule.rule_id: rule for rule in outcome.rule_results}
    assert by_id["COMP-README-001"].status is RuleStatus.FAIL
    assert by_id["COMP-LICENSE-001"].status is RuleStatus.NOT_APPLICABLE


def test_conflicting_rule_categories_are_rejected() -> None:
    completeness = make_rule_result(
        rule_id="SHARED-001", category=RiskCategory.COMPLETENESS, status=RuleStatus.PASS
    )
    security = make_rule_result(
        rule_id="SHARED-001",
        category=RiskCategory.SECURITY,
        status=RuleStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    )

    with pytest.raises(ValueError, match="SHARED-001"):
        aggregate(
            [
                scanner(RiskCategory.COMPLETENESS, rule_results=[completeness]),
                scanner(RiskCategory.SECURITY, rule_results=[security]),
            ]
        )


def test_failed_scanner_without_findings_is_accepted_but_breaks_coverage() -> None:
    outcome = aggregate(
        [
            scanner(RiskCategory.SECURITY, scanner_id="security"),
            scanner(
                RiskCategory.PORTABILITY,
                scanner_id="portability",
                status=ScannerStatus.failed,
            ),
        ]
    )

    assert outcome.findings == ()
    assert "scanner:portability:failed" in outcome.coverage.limitations
    assert outcome.coverage.status.value == "PARTIAL"


def test_not_evaluated_rule_is_a_coverage_limitation() -> None:
    skipped_rule = make_rule_result(
        rule_id="COMP-BUILD-001",
        category=RiskCategory.COMPLETENESS,
        status=RuleStatus.NOT_EVALUATED,
    )

    outcome = aggregate([scanner(RiskCategory.COMPLETENESS, rule_results=[skipped_rule])])

    assert outcome.coverage.status.value == "PARTIAL"
    assert "rule:COMP-BUILD-001:NOT_EVALUATED" in outcome.coverage.limitations


def test_findings_are_sorted_by_severity_confidence_path_and_rule() -> None:
    low = risk("SEC-LOW", severity=Severity.LOW, title="low", path="b.py", identity="low")
    medium = risk("SEC-MED", severity=Severity.MEDIUM, title="med", path="a.py", identity="med")
    critical = risk(
        "SEC-CRIT", severity=Severity.CRITICAL, title="crit", path="z.py", identity="crit"
    )

    outcome = aggregate([scanner(RiskCategory.SECURITY, [low, medium, critical])])

    assert [finding.severity for finding in outcome.findings] == [
        Severity.CRITICAL,
        Severity.MEDIUM,
        Severity.LOW,
    ]


def test_scan_order_does_not_change_the_outcome() -> None:
    first = risk("SEC-AWS-KEY", evidence_hash="c" * 16, identity="one")
    second = risk("SEC-AWS-KEY", evidence_hash="c" * 16, identity="two")
    third = risk(
        "COMP-README-001",
        category=RiskCategory.COMPLETENESS,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        path="README.md",
        title="README missing",
    )

    results = [
        scanner(RiskCategory.SECURITY, [first, second], scanner_id="security"),
        scanner(RiskCategory.COMPLETENESS, [third], scanner_id="completeness"),
        scanner(RiskCategory.PLATFORM, scanner_id="platform"),
        scanner(RiskCategory.PORTABILITY, scanner_id="portability"),
    ]

    baseline = aggregate(results)
    reversed_outcome = aggregate(list(reversed(results)))

    assert baseline.findings == reversed_outcome.findings
    assert baseline.risk_summary == reversed_outcome.risk_summary
    assert baseline.finding_id_map == reversed_outcome.finding_id_map
    assert baseline.coverage == reversed_outcome.coverage
    assert baseline.deduplicated_count == reversed_outcome.deduplicated_count
