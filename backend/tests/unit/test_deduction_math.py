"""Decimal math guarantees for the scoring contract."""

from __future__ import annotations

import itertools
from decimal import Decimal

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.scoring import (
    cap_rule_deduction,
    dimension_score,
    finalize_score,
    single_deduction,
    total_category_deduction,
)


def test_mixed_confidence_deductions() -> None:
    values = [
        single_deduction(Severity.CRITICAL, Confidence.HIGH),
        single_deduction(Severity.HIGH, Confidence.MEDIUM),
        single_deduction(Severity.MEDIUM, Confidence.LOW),
        single_deduction(Severity.LOW, Confidence.HIGH),
    ]
    assert values == [Decimal("40.00"), Decimal("10.00"), Decimal("0.00"), Decimal("3.00")]
    # rule a: min(50, 2x40) = 50, rule b: min(3, 2x3) = 3
    assert total_category_deduction({"a": values[:2], "b": values[2:]}) == Decimal("53.00")


def test_cap_applies_per_rule_not_per_dimension() -> None:
    deductions = {
        "rule.a": [Decimal("20"), Decimal("20"), Decimal("20")],
        "rule.b": [Decimal("8"), Decimal("8")],
    }
    # rule.a capped at 40 (2 x 20), rule.b at 16 => 56
    assert total_category_deduction(deductions) == Decimal("56")


def test_cap_uses_highest_single_value() -> None:
    values = [Decimal("40"), Decimal("3"), Decimal("3")]
    assert cap_rule_deduction(values) == Decimal("46")


def test_cap_result_is_permutation_invariant() -> None:
    values = [Decimal("40"), Decimal("20"), Decimal("8"), Decimal("3")]
    observed = {cap_rule_deduction(list(perm)) for perm in itertools.permutations(values)}
    assert observed == {Decimal("71")}


def test_dimension_never_negative() -> None:
    assert dimension_score(Decimal("250")) == Decimal("0")


def test_finalize_bounds() -> None:
    assert finalize_score(Decimal("120")) == 100
    assert finalize_score(Decimal("-5")) == 0
    assert finalize_score(Decimal("0")) == 0


def test_security_gate_only_lowers() -> None:
    assert finalize_score(Decimal("45"), security_gate=True) == 45
    assert finalize_score(Decimal("59.4"), security_gate=True) == 59
    assert finalize_score(Decimal("100"), security_gate=True) == 59


def test_categories_are_four() -> None:
    assert len(list(RiskCategory)) == 4
