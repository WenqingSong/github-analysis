"""Every point deducted must be traceable from a finding to the final score."""

from __future__ import annotations

from collections import defaultdict
from decimal import ROUND_HALF_UP, Decimal

from app.domain.enums import Confidence, ReadinessLevel, RiskCategory, Severity
from app.domain.models.risk import Finding
from tests.unit.scoring.support import dimension, evaluate, finding

COMPLETENESS = RiskCategory.COMPLETENESS
PORTABILITY = RiskCategory.PORTABILITY
SECURITY = RiskCategory.SECURITY


def _sample() -> list[Finding]:
    return [
        # same rule family, one location reported as two occurrences
        finding(
            "SEC-AWS-KEY",
            category=SECURITY,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            occurrences=2,
            path=".env",
        ),
        # same family, weaker grading, different file -> merged into one rule group
        finding(
            "SEC-AWS-KEY",
            category=SECURITY,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            path="config/settings.py",
        ),
        finding(
            "SEC-PRIVATE-KEY",
            category=SECURITY,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            path="keys/id_rsa",
        ),
        finding(
            "COMP-README-001",
            category=COMPLETENESS,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            path="README.md",
        ),
        finding(
            "PORT-ABS-PATH",
            category=PORTABILITY,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            path="scripts/deploy.sh",
        ),
    ]


def test_deductions_reconcile_with_dimensions_and_final_score() -> None:
    items = _sample()
    score = evaluate(items)

    by_rule = {detail.rule_family: detail for detail in score.deductions}
    assert set(by_rule) == {"sec-aws-key", "sec-private-key", "comp-readme-001", "port-abs-path"}

    aws = by_rule["sec-aws-key"]
    assert aws.occurrence_count == 3
    assert aws.unit_deduction == Decimal("40.00")
    assert aws.raw_deduction == Decimal("90.00")
    assert aws.applied_deduction == Decimal("80.00")
    assert aws.capped is True
    assert len(aws.finding_ids) == 2
    assert aws.severity is Severity.CRITICAL
    assert aws.confidence is Confidence.HIGH

    for detail in score.deductions:
        assert detail.applied_deduction == min(
            detail.raw_deduction, Decimal("2") * detail.unit_deduction
        )
        assert detail.capped is (detail.applied_deduction < detail.raw_deduction)

    totals: dict[RiskCategory, Decimal] = defaultdict(lambda: Decimal("0"))
    for detail in score.deductions:
        totals[detail.category] += detail.applied_deduction

    assert totals[SECURITY] == Decimal("88.00")
    assert totals[COMPLETENESS] == Decimal("20.00")
    assert totals[PORTABILITY] == Decimal("1.50")
    assert totals[RiskCategory.PLATFORM] == Decimal("0")

    for item in score.dimensions:
        if item.applicable:
            assert item.deduction == totals[item.category]
            assert item.score == max(Decimal("100") - item.deduction, Decimal("0"))

    assert dimension(score, SECURITY).score == Decimal("12")
    assert dimension(score, PORTABILITY).score == Decimal("98.5")

    expected_raw = sum(
        (Decimal(item.effective_weight) * Decimal(item.score) for item in score.dimensions),
        Decimal("0"),
    )
    assert score.raw_score == expected_raw == Decimal("67.3")
    assert score.final_score == 59
    assert score.security_gate_triggered is True
    assert score.security_gate_reason is not None
    assert "SEC-AWS-KEY" in score.security_gate_reason
    assert score.readiness_level is ReadinessLevel.NOT_READY


def test_every_finding_id_is_referenced_exactly_once() -> None:
    items = _sample()
    score = evaluate(items)

    referenced = [finding_id for detail in score.deductions for finding_id in detail.finding_ids]

    assert len(referenced) == len(set(referenced)) == len(items)
    assert set(referenced) == {item.id for item in items}


def test_occurrence_counts_reconcile_with_input_findings() -> None:
    items = _sample()
    score = evaluate(items)

    expected: dict[str, int] = defaultdict(int)
    for item in items:
        expected[item.rule_id] += item.occurrence_count

    for detail in score.deductions:
        assert detail.occurrence_count == expected[detail.rule_id]


def test_final_score_is_the_rounded_raw_score() -> None:
    score = evaluate(_sample())

    expected = int(Decimal(score.raw_score).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    assert score.final_score == min(expected, 59)


def test_provisional_score_keeps_the_deduction_trail() -> None:
    from tests.factories import make_coverage

    score = evaluate(
        _sample(),
        coverage=make_coverage(total_files=10, excluded_files=0, unscanned_files=3),
    )

    assert score.provisional is True
    assert score.final_score is None
    assert score.deductions
    assert sum((detail.applied_deduction for detail in score.deductions), Decimal("0")) == Decimal(
        "109.50"
    )
