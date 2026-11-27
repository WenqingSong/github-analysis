"""Acceptance tests 6 and 7: partial scans never score; scoring constants and rules."""

from __future__ import annotations

import itertools
from decimal import Decimal

import pytest
from pydantic import ValidationError

from app.domain.enums import Confidence, ReadinessLevel, RiskCategory, Severity
from app.domain.models import ReadinessScore
from app.domain.scoring import (
    BASE_DEDUCTIONS,
    CATEGORY_WEIGHTS,
    CONFIDENCE_FACTORS,
    SECURITY_SCORE_CAP,
    cap_rule_deduction,
    dimension_score,
    effective_weights,
    finalize_score,
    readiness_level_for,
    single_deduction,
)
from tests.factories import make_coverage, make_deduction_detail, make_report, make_score


def test_dimension_weights_are_frozen() -> None:
    assert CATEGORY_WEIGHTS[RiskCategory.COMPLETENESS] == Decimal("0.30")
    assert CATEGORY_WEIGHTS[RiskCategory.PLATFORM] == Decimal("0.20")
    assert CATEGORY_WEIGHTS[RiskCategory.PORTABILITY] == Decimal("0.20")
    assert CATEGORY_WEIGHTS[RiskCategory.SECURITY] == Decimal("0.30")
    assert sum(CATEGORY_WEIGHTS.values()) == Decimal("1.00")


def test_base_deductions_are_frozen() -> None:
    assert BASE_DEDUCTIONS[Severity.CRITICAL] == Decimal("40")
    assert BASE_DEDUCTIONS[Severity.HIGH] == Decimal("20")
    assert BASE_DEDUCTIONS[Severity.MEDIUM] == Decimal("8")
    assert BASE_DEDUCTIONS[Severity.LOW] == Decimal("3")
    assert BASE_DEDUCTIONS[Severity.INFO] == Decimal("0")


def test_confidence_factors_are_frozen() -> None:
    assert CONFIDENCE_FACTORS[Confidence.HIGH] == Decimal("1.0")
    assert CONFIDENCE_FACTORS[Confidence.MEDIUM] == Decimal("0.5")
    assert CONFIDENCE_FACTORS[Confidence.LOW] == Decimal("0.0")


def test_single_deduction_precision() -> None:
    assert single_deduction(Severity.CRITICAL, Confidence.HIGH) == Decimal("40.00")
    assert single_deduction(Severity.HIGH, Confidence.MEDIUM) == Decimal("10.00")
    assert single_deduction(Severity.MEDIUM, Confidence.MEDIUM) == Decimal("4.00")
    assert single_deduction(Severity.LOW, Confidence.HIGH) == Decimal("3.00")
    assert isinstance(single_deduction(Severity.LOW, Confidence.HIGH), Decimal)


def test_low_confidence_never_deducts() -> None:
    for severity in Severity:
        assert single_deduction(severity, Confidence.LOW) == Decimal("0.00")


def test_info_never_deducts() -> None:
    for confidence in Confidence:
        assert single_deduction(Severity.INFO, confidence) == Decimal("0.00")


def test_same_rule_cap_is_twice_the_highest() -> None:
    assert cap_rule_deduction([Decimal("20")] * 3) == Decimal("40")
    assert cap_rule_deduction([Decimal("20")]) == Decimal("20")
    assert cap_rule_deduction([Decimal("20")] * 100) == Decimal("40")
    assert cap_rule_deduction([]) == Decimal("0")


def test_same_rule_cap_is_order_independent() -> None:
    values = [Decimal("40"), Decimal("20"), Decimal("10"), Decimal("0.00")]
    # sum 70 < 2 x 40 = 80, so the cap never bites and order cannot matter
    results = {cap_rule_deduction(list(perm)) for perm in itertools.permutations(values)}
    assert results == {Decimal("70.00")}


def test_dimension_score_floors_at_zero() -> None:
    assert dimension_score(Decimal("0")) == Decimal("100")
    assert dimension_score(Decimal("35.5")) == Decimal("64.5")
    assert dimension_score(Decimal("140")) == Decimal("0")


def test_effective_weights_renormalise() -> None:
    weights = effective_weights(dict.fromkeys(RiskCategory, True))
    assert weights == CATEGORY_WEIGHTS

    partial = effective_weights(
        {category: category is not RiskCategory.SECURITY for category in RiskCategory}
    )
    assert partial[RiskCategory.SECURITY] == Decimal("0")
    assert sum(partial.values()) == Decimal("1.0000")
    assert partial[RiskCategory.COMPLETENESS] == Decimal("0.4286")


def test_no_applicable_dimension_never_produces_a_score() -> None:
    score = make_score(applicable=())
    assert score.provisional is True
    assert score.final_score is None
    assert score.readiness_level is ReadinessLevel.UNKNOWN


def test_partial_coverage_report_is_rejected() -> None:
    coverage = make_coverage(total_files=10, excluded_files=2, unscanned_files=2)
    with pytest.raises(ValidationError):
        make_report(coverage=coverage, score=make_score(score=92))


def test_partial_coverage_report_accepts_provisional_score() -> None:
    coverage = make_coverage(total_files=10, excluded_files=2, unscanned_files=2)
    report = make_report(coverage=coverage, score=make_score(provisional=True))
    assert report.score.final_score is None
    assert report.is_cacheable is False


def test_security_gate_caps_at_59() -> None:
    score = make_score(score=92, security_gate=True)
    assert score.security_gate_triggered is True
    assert score.final_score == SECURITY_SCORE_CAP
    assert score.readiness_level is ReadinessLevel.NOT_READY


def test_security_gate_requires_reason() -> None:
    payload = make_score(score=92, security_gate=True).model_dump()
    payload["security_gate_reason"] = None
    with pytest.raises(ValidationError):
        ReadinessScore(**payload)


def test_readiness_level_mapping() -> None:
    assert readiness_level_for(100) is ReadinessLevel.READY
    assert readiness_level_for(90) is ReadinessLevel.READY
    assert readiness_level_for(89) is ReadinessLevel.MOSTLY_READY
    assert readiness_level_for(75) is ReadinessLevel.MOSTLY_READY
    assert readiness_level_for(74) is ReadinessLevel.NEEDS_REMEDIATION
    assert readiness_level_for(60) is ReadinessLevel.NEEDS_REMEDIATION
    assert readiness_level_for(59) is ReadinessLevel.NOT_READY
    assert readiness_level_for(0) is ReadinessLevel.NOT_READY
    assert readiness_level_for(None) is ReadinessLevel.UNKNOWN


def test_final_score_uses_round_half_up() -> None:
    assert finalize_score(Decimal("89.4")) == 89
    assert finalize_score(Decimal("89.5")) == 90
    assert finalize_score(Decimal("59.5"), security_gate=True) == 59


def test_deduction_detail_flags_the_cap() -> None:
    detail = make_deduction_detail(occurrences=5)
    assert detail.unit_deduction == Decimal("20.00")
    assert detail.raw_deduction == Decimal("100.00")
    assert detail.applied_deduction == Decimal("40.00")
    assert detail.capped is True


def test_deduction_detail_rejects_wrong_cap() -> None:
    payload = make_deduction_detail(occurrences=5).model_dump()
    payload["applied_deduction"] = Decimal("100")
    payload["capped"] = False
    with pytest.raises(ValidationError):
        from app.domain.models import DeductionDetail

        DeductionDetail(**payload)


def test_score_serialises_numbers() -> None:
    payload = make_score(score=92).model_dump(mode="json")
    assert payload["final_score"] == 92
    assert payload["raw_score"] == pytest.approx(92.0)
    assert payload["dimensions"][0]["weight"] == pytest.approx(0.3)
