"""Order independence and repeatability of the scoring engine."""

from __future__ import annotations

import itertools

from app.domain.enums import Confidence, RiskCategory, Severity
from tests.unit.scoring.support import evaluate, finding

COMPLETENESS = RiskCategory.COMPLETENESS
PORTABILITY = RiskCategory.PORTABILITY
SECURITY = RiskCategory.SECURITY


def _mixed_findings():
    return [
        finding(
            "SEC-AWS-KEY",
            category=SECURITY,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            occurrences=2,
        ),
        finding(
            "SEC-AWS-KEY",
            category=SECURITY,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            path="config/settings.py",
        ),
        finding(
            "COMP-README-001",
            category=COMPLETENESS,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            path="README.md",
        ),
        finding(
            "PORT-ABS-PATH",
            category=PORTABILITY,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            path="scripts/deploy.sh",
        ),
    ]


def test_every_finding_permutation_scores_identically() -> None:
    items = _mixed_findings()

    payloads = {repr(evaluate(list(order)).model_dump()) for order in itertools.permutations(items)}

    assert len(payloads) == 1


def test_repeated_evaluation_is_byte_identical() -> None:
    items = _mixed_findings()

    assert len({repr(evaluate(items).model_dump()) for _ in range(5)}) == 1


def test_deduction_details_are_sorted_by_category_then_rule_family() -> None:
    score = evaluate(_mixed_findings())

    keys = [(detail.category.value, detail.rule_family) for detail in score.deductions]
    assert keys == sorted(keys)
    assert len(keys) == 3
    assert score.security_gate_triggered is True
    assert score.final_score == 59
