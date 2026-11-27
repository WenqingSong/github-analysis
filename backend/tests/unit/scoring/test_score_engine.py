"""Deterministic scoring: deductions, weights, gate, provisional and levels."""

from __future__ import annotations

from decimal import Decimal

import pytest

from app.domain.enums import (
    Confidence,
    CoverageStatus,
    ReadinessLevel,
    RiskCategory,
    RuleStatus,
    Severity,
)
from tests.factories import make_coverage, make_rule_result
from tests.unit.scoring.support import (
    deductions_by_category,
    dimension,
    evaluate,
    finding,
    findings_from,
)

COMPLETENESS = RiskCategory.COMPLETENESS
PLATFORM = RiskCategory.PLATFORM
PORTABILITY = RiskCategory.PORTABILITY
SECURITY = RiskCategory.SECURITY


def test_zero_risk_complete_report_scores_100() -> None:
    score = evaluate()

    assert score.provisional is False
    assert score.raw_score == Decimal("100")
    assert score.final_score == 100
    assert score.readiness_level is ReadinessLevel.READY
    assert score.security_gate_triggered is False
    assert score.deductions == ()
    assert {item.category: item.score for item in score.dimensions} == {
        COMPLETENESS: Decimal("100"),
        PLATFORM: Decimal("100"),
        PORTABILITY: Decimal("100"),
        SECURITY: Decimal("100"),
    }
    assert {item.category: item.effective_weight for item in score.dimensions} == {
        COMPLETENESS: Decimal("0.3000"),
        PLATFORM: Decimal("0.2000"),
        PORTABILITY: Decimal("0.2000"),
        SECURITY: Decimal("0.3000"),
    }


def test_single_high_risk_deducts_twenty_points() -> None:
    score = evaluate(
        [
            finding(
                "COMP-README-001",
                category=COMPLETENESS,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
            )
        ]
    )

    completeness = dimension(score, COMPLETENESS)
    assert completeness.deduction == Decimal("20")
    assert completeness.score == Decimal("80")
    assert score.raw_score == Decimal("94")
    assert score.final_score == 94
    assert score.readiness_level is ReadinessLevel.READY
    detail = score.deductions[0]
    assert detail.unit_deduction == Decimal("20.00")
    assert detail.raw_deduction == Decimal("20.00")
    assert detail.applied_deduction == Decimal("20.00")
    assert detail.capped is False


@pytest.mark.parametrize(
    ("severity", "expected_final"),
    [
        (Severity.CRITICAL, 88),
        (Severity.HIGH, 94),
        (Severity.MEDIUM, 98),
        (Severity.LOW, 99),
        (Severity.INFO, 100),
    ],
)
def test_five_severities(severity: Severity, expected_final: int) -> None:
    score = evaluate(
        [finding("COMP-X", category=COMPLETENESS, severity=severity, confidence=Confidence.HIGH)]
    )

    assert score.final_score == expected_final
    assert dimension(score, COMPLETENESS).deduction == Decimal(
        {"CRITICAL": "40", "HIGH": "20", "MEDIUM": "8", "LOW": "3", "INFO": "0"}[severity.value]
    )


@pytest.mark.parametrize(
    ("confidence", "expected_deduction", "expected_final"),
    [
        (Confidence.HIGH, Decimal("20"), 94),
        (Confidence.MEDIUM, Decimal("10"), 97),
        (Confidence.LOW, Decimal("0"), 100),
    ],
)
def test_three_confidences(
    confidence: Confidence, expected_deduction: Decimal, expected_final: int
) -> None:
    score = evaluate(
        [finding("COMP-X", category=COMPLETENESS, severity=Severity.HIGH, confidence=confidence)]
    )

    assert dimension(score, COMPLETENESS).deduction == expected_deduction
    assert score.final_score == expected_final


def test_fractional_deduction_keeps_two_decimals() -> None:
    score = evaluate(
        [
            finding(
                "PORT-LOW-MEDIUM",
                category=PORTABILITY,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
            )
        ]
    )

    portability = dimension(score, PORTABILITY)
    assert portability.deduction == Decimal("1.50")
    assert portability.score == Decimal("98.50")
    assert score.raw_score == Decimal("99.7")
    assert score.final_score == 100
    detail = score.deductions[0]
    assert detail.unit_deduction == Decimal("1.50")
    assert detail.applied_deduction == Decimal("1.50")
    assert detail.capped is False


def test_same_rule_is_capped_at_twice_its_highest_single_deduction() -> None:
    score = evaluate(
        [
            finding(
                "SEC-REPEATED",
                category=SECURITY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                occurrences=3,
            )
        ]
    )

    detail = score.deductions[0]
    assert detail.occurrence_count == 3
    assert detail.raw_deduction == Decimal("60.00")
    assert detail.applied_deduction == Decimal("40.00")
    assert detail.capped is True
    assert dimension(score, SECURITY).deduction == Decimal("40")
    assert score.raw_score == Decimal("88")
    assert score.security_gate_triggered is False


def test_rule_cap_uses_the_highest_value_even_when_it_arrives_last() -> None:
    risky = [
        finding(
            "PORT-RULE",
            category=PORTABILITY,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            path=f"scripts/script_{index}.sh",
        )
        for index in range(2)
    ]
    worst = finding(
        "PORT-RULE",
        category=PORTABILITY,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        path="scripts/deploy.sh",
    )

    forward = evaluate([*risky, worst])
    backward = evaluate([worst, *risky])

    for score in (forward, backward):
        detail = score.deductions[0]
        assert detail.raw_deduction == Decimal("46.00")
        assert detail.applied_deduction == Decimal("46.00")
        assert detail.capped is False
        assert score.raw_score == Decimal("90.8")
        assert score.final_score == 91

    assert forward.deductions == backward.deductions


def test_different_rules_deduct_independently() -> None:
    score = evaluate(
        findings_from(
            SECURITY,
            [
                ("SEC-A", Severity.HIGH, Confidence.HIGH),
                ("SEC-B", Severity.HIGH, Confidence.HIGH),
            ],
        )
    )

    assert len(score.deductions) == 2
    assert {detail.applied_deduction for detail in score.deductions} == {Decimal("20.00")}
    assert dimension(score, SECURITY).deduction == Decimal("40")


def test_a_dimension_can_reach_zero_without_going_negative() -> None:
    score = evaluate(
        findings_from(
            SECURITY,
            [(f"SEC-{index}", Severity.HIGH, Confidence.HIGH) for index in range(5)],
        )
    )

    security = dimension(score, SECURITY)
    assert security.deduction == Decimal("100")
    assert security.score == Decimal("0")
    assert score.raw_score == Decimal("70")
    assert score.final_score == 70
    assert score.readiness_level is ReadinessLevel.NEEDS_REMEDIATION


def test_over_deducting_a_dimension_stops_at_zero() -> None:
    score = evaluate(
        findings_from(
            PLATFORM,
            [(f"PLAT-{index}", Severity.CRITICAL, Confidence.HIGH) for index in range(3)],
        )
    )

    platform = dimension(score, PLATFORM)
    assert platform.deduction == Decimal("120")
    assert platform.score == Decimal("0")
    assert score.final_score == 80


def test_inapplicable_dimension_reweights_the_others() -> None:
    score = evaluate(
        [
            finding(
                "COMP-README-001",
                category=COMPLETENESS,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
            )
        ],
        applicability={COMPLETENESS: True, PLATFORM: False, PORTABILITY: True, SECURITY: True},
    )

    platform = dimension(score, PLATFORM)
    assert platform.applicable is False
    assert platform.score is None
    assert platform.deduction == Decimal("0")
    assert platform.effective_weight == Decimal("0")
    assert platform.weight == Decimal("0.20")

    weights = {item.category: item.effective_weight for item in score.dimensions}
    assert weights[COMPLETENESS] == Decimal("0.3750")
    assert weights[PORTABILITY] == Decimal("0.2500")
    assert weights[SECURITY] == Decimal("0.3750")
    assert sum(weights.values()) == Decimal("1.0000")
    assert score.raw_score == Decimal("92.5")
    assert score.final_score == 93
    assert score.readiness_level is ReadinessLevel.READY


def test_no_applicable_dimension_is_provisional() -> None:
    score = evaluate(
        applicability=dict.fromkeys(RiskCategory, False),
    )

    assert score.provisional is True
    assert score.raw_score is None
    assert score.final_score is None
    assert score.readiness_level is ReadinessLevel.UNKNOWN
    assert all(item.applicable is False for item in score.dimensions)
    assert all(item.score is None for item in score.dimensions)


def test_a_dimension_with_findings_is_never_treated_as_inapplicable() -> None:
    score = evaluate(
        [
            finding(
                "COMP-README-001",
                category=COMPLETENESS,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
            )
        ],
        applicability=dict.fromkeys(RiskCategory, False),
    )

    assert score.provisional is False
    assert dimension(score, COMPLETENESS).applicable is True
    assert {item.category: item.applicable for item in score.dimensions} == {
        COMPLETENESS: True,
        PLATFORM: False,
        PORTABILITY: False,
        SECURITY: False,
    }
    assert score.final_score == 97


def test_incomplete_coverage_never_produces_an_official_score() -> None:
    coverage = make_coverage(total_files=10, excluded_files=2, unscanned_files=2)
    assert coverage.status is CoverageStatus.PARTIAL

    score = evaluate(
        [
            finding(
                "SEC-AWS-KEY",
                category=SECURITY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
            )
        ],
        coverage=coverage,
    )

    assert score.provisional is True
    assert score.raw_score is None
    assert score.final_score is None
    assert score.readiness_level is ReadinessLevel.UNKNOWN
    # the deductions are still reported: they are the provisional explanation
    assert len(score.deductions) == 1
    assert dimension(score, SECURITY).deduction == Decimal("20")


def test_not_evaluated_rule_blocks_the_official_score() -> None:
    rule = make_rule_result(
        rule_id="COMP-BUILD-001",
        category=COMPLETENESS,
        status=RuleStatus.NOT_EVALUATED,
    )

    score = evaluate(rule_results=[rule])

    assert score.provisional is True
    assert score.final_score is None
    assert score.readiness_level is ReadinessLevel.UNKNOWN


def test_provisional_reason_is_explainable() -> None:
    from app.domain.models.aggregation import ScoreInput
    from app.domain.scoring.engine import provisional_reason

    def build(*, coverage, applicability) -> ScoreInput:
        return ScoreInput(
            findings=(),
            rule_results=(),
            coverage=coverage,
            applicability=applicability,
        )

    assert (
        provisional_reason(
            build(
                coverage=make_coverage(),
                applicability=dict.fromkeys(RiskCategory, True),
            )
        )
        is None
    )
    assert "PARTIAL" in provisional_reason(
        build(
            coverage=make_coverage(total_files=10, excluded_files=2, unscanned_files=2),
            applicability=dict.fromkeys(RiskCategory, True),
        )
    )
    assert (
        provisional_reason(
            build(
                coverage=make_coverage(),
                applicability=dict.fromkeys(RiskCategory, False),
            )
        )
        == "no applicable dimension"
    )


def test_not_applicable_rule_does_not_block_the_score() -> None:
    rule = make_rule_result(
        rule_id="PLAT-WINDOWS-001",
        category=PLATFORM,
        status=RuleStatus.NOT_APPLICABLE,
    )

    score = evaluate(rule_results=[rule])

    assert score.provisional is False
    assert score.final_score == 100


def test_security_gate_caps_a_high_confidence_critical_security_risk() -> None:
    score = evaluate(
        [
            finding(
                "SEC-AWS-SECRET",
                category=SECURITY,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
            )
        ]
    )

    assert score.security_gate_triggered is True
    assert score.security_gate_reason is not None
    assert "SEC-AWS-SECRET" in score.security_gate_reason
    assert score.raw_score == Decimal("88")
    assert score.final_score == 59
    assert score.readiness_level is ReadinessLevel.NOT_READY


def test_non_security_critical_risk_does_not_trigger_the_gate() -> None:
    score = evaluate(
        [
            finding(
                "COMP-CRITICAL",
                category=COMPLETENESS,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
            )
        ]
    )

    assert score.security_gate_triggered is False
    assert score.security_gate_reason is None
    assert score.final_score == 88
    assert score.readiness_level is ReadinessLevel.MOSTLY_READY


def test_security_gate_triggers_with_critical_and_high_security_findings() -> None:
    score = evaluate(
        findings_from(
            SECURITY,
            [
                ("SEC-LEAK", Severity.CRITICAL, Confidence.HIGH),
                ("SEC-WEAK-HASH", Severity.HIGH, Confidence.HIGH),
            ],
        )
    )

    assert dimension(score, SECURITY).deduction == Decimal("60")
    assert score.raw_score == Decimal("82")
    assert score.security_gate_triggered is True
    assert score.security_gate_reason is not None
    assert "SEC-LEAK" in score.security_gate_reason
    assert score.final_score == 59
    assert score.readiness_level is ReadinessLevel.NOT_READY


def test_medium_confidence_critical_security_risk_does_not_trigger_the_gate() -> None:
    score = evaluate(
        [
            finding(
                "SEC-LEAK",
                category=SECURITY,
                severity=Severity.CRITICAL,
                confidence=Confidence.MEDIUM,
            )
        ]
    )

    assert dimension(score, SECURITY).deduction == Decimal("20")
    assert score.security_gate_triggered is False
    assert score.security_gate_reason is None
    assert score.final_score == 94
    assert score.readiness_level is ReadinessLevel.READY


def test_provisional_gate_explains_itself_without_emitting_a_score() -> None:
    score = evaluate(
        [
            finding(
                "SEC-LEAK",
                category=SECURITY,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
            )
        ],
        coverage=make_coverage(total_files=10, excluded_files=2, unscanned_files=2),
    )

    assert score.security_gate_triggered is True
    assert score.security_gate_reason is not None
    assert score.provisional is True
    assert score.raw_score is None
    assert score.final_score is None
    assert score.readiness_level is ReadinessLevel.UNKNOWN


def test_prefixed_rule_ids_share_one_deduction_group() -> None:
    # gitleaks and the custom ruleset name the same family; the cap must see the
    # accumulated value, not two independent rules.
    score = evaluate(
        [
            finding(
                "gitleaks.aws-access-key",
                category=SECURITY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                path="a.env",
            ),
            finding(
                "aws-access-key",
                category=SECURITY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                path="b.env",
            ),
        ]
    )

    assert len(score.deductions) == 1
    detail = score.deductions[0]
    assert detail.rule_family == "aws-access-key"
    assert detail.occurrence_count == 2
    assert detail.raw_deduction == Decimal("40.00")
    assert detail.capped is False
    assert len(detail.finding_ids) == 2
    assert score.final_score == 88


def test_gate_never_raises_a_score_that_is_already_below_59() -> None:
    score = evaluate(
        [
            *findings_from(
                COMPLETENESS,
                [(f"COMP-CRIT-{index}", Severity.CRITICAL, Confidence.HIGH) for index in range(3)],
            ),
            *findings_from(
                SECURITY,
                [(f"SEC-CRIT-{index}", Severity.CRITICAL, Confidence.HIGH) for index in range(3)],
            ),
        ]
    )

    assert score.security_gate_triggered is True
    assert score.raw_score == Decimal("40")
    assert score.final_score == 40
    assert score.readiness_level is ReadinessLevel.NOT_READY


def test_final_score_uses_round_half_up() -> None:
    # Portability deductions 40 + 8 + 8 + 1.5 = 57.5 -> raw 88.5.
    # Banker's rounding would produce 88; the contract requires 89.
    score = evaluate(
        findings_from(
            PORTABILITY,
            [
                ("PORT-A", Severity.CRITICAL, Confidence.HIGH),
                ("PORT-B", Severity.MEDIUM, Confidence.HIGH),
                ("PORT-C", Severity.MEDIUM, Confidence.HIGH),
                ("PORT-D", Severity.LOW, Confidence.MEDIUM),
            ],
        )
    )

    assert score.raw_score == Decimal("88.5")
    assert score.final_score == 89
    assert score.readiness_level is ReadinessLevel.MOSTLY_READY


BOUNDARY_CASES: list[
    tuple[dict[RiskCategory, list[tuple[str, Severity, Confidence]]], int, ReadinessLevel]
] = [
    ({}, 100, ReadinessLevel.READY),
    (
        {
            PORTABILITY: [
                ("P-A", Severity.CRITICAL, Confidence.HIGH),
                ("P-B", Severity.HIGH, Confidence.MEDIUM),
            ]
        },
        90,
        ReadinessLevel.READY,
    ),
    (
        {
            PORTABILITY: [
                ("P-A", Severity.CRITICAL, Confidence.HIGH),
                ("P-B", Severity.MEDIUM, Confidence.HIGH),
                ("P-C", Severity.MEDIUM, Confidence.MEDIUM),
                ("P-D", Severity.LOW, Confidence.HIGH),
            ]
        },
        89,
        ReadinessLevel.MOSTLY_READY,
    ),
    (
        {
            COMPLETENESS: [
                ("C-A", Severity.CRITICAL, Confidence.HIGH),
                ("C-B", Severity.HIGH, Confidence.MEDIUM),
            ],
            PORTABILITY: [
                ("P-A", Severity.CRITICAL, Confidence.HIGH),
                ("P-B", Severity.HIGH, Confidence.MEDIUM),
            ],
        },
        75,
        ReadinessLevel.MOSTLY_READY,
    ),
    (
        {
            COMPLETENESS: [
                ("C-A", Severity.CRITICAL, Confidence.HIGH),
                ("C-B", Severity.HIGH, Confidence.HIGH),
            ],
            PORTABILITY: [("P-A", Severity.CRITICAL, Confidence.HIGH)],
        },
        74,
        ReadinessLevel.NEEDS_REMEDIATION,
    ),
    (
        {
            COMPLETENESS: [
                ("C-A", Severity.CRITICAL, Confidence.HIGH),
                ("C-B", Severity.CRITICAL, Confidence.HIGH),
                ("C-C", Severity.HIGH, Confidence.HIGH),
            ],
            PORTABILITY: [
                ("P-A", Severity.CRITICAL, Confidence.HIGH),
                ("P-B", Severity.HIGH, Confidence.MEDIUM),
            ],
        },
        60,
        ReadinessLevel.NEEDS_REMEDIATION,
    ),
    (
        {
            COMPLETENESS: [
                ("C-A", Severity.CRITICAL, Confidence.HIGH),
                ("C-B", Severity.CRITICAL, Confidence.HIGH),
                ("C-C", Severity.HIGH, Confidence.HIGH),
            ],
            PORTABILITY: [
                ("P-A", Severity.CRITICAL, Confidence.HIGH),
                ("P-B", Severity.MEDIUM, Confidence.HIGH),
                ("P-C", Severity.MEDIUM, Confidence.MEDIUM),
                ("P-D", Severity.LOW, Confidence.HIGH),
            ],
        },
        59,
        ReadinessLevel.NOT_READY,
    ),
    (
        {
            COMPLETENESS: [(f"C-{index}", Severity.HIGH, Confidence.HIGH) for index in range(5)],
            PLATFORM: [(f"PL-{index}", Severity.HIGH, Confidence.HIGH) for index in range(5)],
            PORTABILITY: [(f"PO-{index}", Severity.HIGH, Confidence.HIGH) for index in range(5)],
            SECURITY: [(f"S-{index}", Severity.HIGH, Confidence.HIGH) for index in range(5)],
        },
        0,
        ReadinessLevel.NOT_READY,
    ),
]


@pytest.mark.parametrize(("spec", "expected_score", "expected_level"), BOUNDARY_CASES)
def test_readiness_boundaries(
    spec: dict[RiskCategory, list[tuple[str, Severity, Confidence]]],
    expected_score: int,
    expected_level: ReadinessLevel,
) -> None:
    items = []
    for category, rules in spec.items():
        items.extend(findings_from(category, rules))

    score = evaluate(items)

    assert score.final_score == expected_score
    assert score.readiness_level is expected_level
    assert score.security_gate_triggered is False


def test_deduction_totals_match_the_dimension_scores() -> None:
    score = evaluate(
        [
            *findings_from(
                COMPLETENESS,
                [
                    ("C-A", Severity.HIGH, Confidence.HIGH),
                    ("C-B", Severity.MEDIUM, Confidence.MEDIUM),
                ],
            ),
            *findings_from(SECURITY, [("S-A", Severity.MEDIUM, Confidence.HIGH)]),
        ]
    )

    totals = deductions_by_category(score)
    assert totals[COMPLETENESS] == Decimal("24")
    assert totals[SECURITY] == Decimal("8")
    for item in score.dimensions:
        if item.applicable:
            assert item.deduction == totals[item.category]
            assert item.score == Decimal("100") - item.deduction
