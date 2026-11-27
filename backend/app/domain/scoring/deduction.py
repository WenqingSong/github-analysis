"""Reference deduction helpers (contract level, deterministic).

BE-05 owns the full scoring engine; it must reuse these helpers instead of
re-implementing the arithmetic. All values are :class:`decimal.Decimal` so that
the result never depends on float representation or iteration order.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from decimal import ROUND_HALF_UP, Decimal
from typing import TYPE_CHECKING

from app.domain.enums import Confidence, ReadinessLevel, RiskCategory, Severity
from app.domain.scoring.constants import (
    BASE_DEDUCTIONS,
    CATEGORY_WEIGHTS,
    CONFIDENCE_FACTORS,
    DEDUCTION_QUANT,
    DIMENSION_INITIAL_SCORE,
    MAX_FINAL_SCORE,
    MAX_SAME_RULE_MULTIPLIER,
    MIN_FINAL_SCORE,
    SECURITY_SCORE_CAP,
    WEIGHT_QUANT,
    readiness_level_for,
)

if TYPE_CHECKING:  # pragma: no cover - avoids models <-> scoring package cycle
    from app.domain.models.risk import Finding
    from app.domain.models.scoring import DimensionScore

ZERO = Decimal("0")


def single_deduction(severity: Severity, confidence: Confidence) -> Decimal:
    """Effective deduction for one occurrence of one rule."""
    value = BASE_DEDUCTIONS[severity] * CONFIDENCE_FACTORS[confidence]
    return value.quantize(DEDUCTION_QUANT, rounding=ROUND_HALF_UP)


def cap_rule_deduction(deductions: Sequence[Decimal]) -> Decimal:
    """Cap a single rule's accumulated deduction at 2x its highest single value.

    Must be computed from the whole set (max first), never incrementally, so the
    result is order independent.
    """
    if not deductions:
        return ZERO
    values = [Decimal(value) for value in deductions]
    return min(sum(values, ZERO), MAX_SAME_RULE_MULTIPLIER * max(values))


def total_category_deduction(rule_deductions: Mapping[str, Sequence[Decimal]]) -> Decimal:
    """Sum per-rule capped deductions for one dimension."""
    return sum((cap_rule_deduction(values) for values in rule_deductions.values()), ZERO)


def dimension_score(deduction: Decimal) -> Decimal:
    """Dimension score floor at 0."""
    return max(DIMENSION_INITIAL_SCORE - Decimal(deduction), ZERO)


def effective_weights(applicability: Mapping[RiskCategory, bool]) -> dict[RiskCategory, Decimal]:
    """Renormalise weights over applicable dimensions; zero for the others.

    Rounding drift is absorbed by the largest applicable weight so the total is
    exactly 1.0000.
    """
    applicable = [category for category in CATEGORY_WEIGHTS if applicability.get(category, False)]
    weights: dict[RiskCategory, Decimal] = dict.fromkeys(CATEGORY_WEIGHTS, ZERO)
    if not applicable:
        return weights
    total = sum((CATEGORY_WEIGHTS[category] for category in applicable), ZERO)
    for category in applicable:
        weights[category] = (CATEGORY_WEIGHTS[category] / total).quantize(
            WEIGHT_QUANT, rounding=ROUND_HALF_UP
        )
    drift = Decimal("1") - sum(weights.values(), ZERO)
    if drift != 0:
        largest = max(applicable, key=lambda category: weights[category])
        weights[largest] = (weights[largest] + drift).quantize(WEIGHT_QUANT)
    return weights


def weighted_raw_score(dimensions: Iterable[DimensionScore]) -> Decimal:
    """Weighted sum of applicable dimension scores (unrounded)."""
    total = ZERO
    for dimension in dimensions:
        if dimension.applicable and dimension.score is not None:
            total += Decimal(dimension.effective_weight) * Decimal(dimension.score)
    return total


def security_gate_triggered(findings: Iterable[Finding]) -> bool:
    """HIGH-confidence CRITICAL security findings cap the total score at 59."""
    return any(
        finding.category is RiskCategory.SECURITY
        and finding.severity is Severity.CRITICAL
        and finding.confidence is Confidence.HIGH
        for finding in findings
    )


def finalize_score(
    raw_score: Decimal,
    *,
    security_gate: bool = False,
) -> int:
    """ROUND_HALF_UP to an integer, then apply the security cap."""
    value = int(Decimal(raw_score).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if security_gate:
        value = min(value, SECURITY_SCORE_CAP)
    return max(min(value, MAX_FINAL_SCORE), MIN_FINAL_SCORE)


def readiness_level(score: int | None) -> ReadinessLevel:
    return readiness_level_for(score)


def evidence_identity_digest(value: str) -> str:
    """Stable short digest used when only a normalised snippet is available."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


__all__ = [
    "cap_rule_deduction",
    "dimension_score",
    "effective_weights",
    "evidence_identity_digest",
    "finalize_score",
    "readiness_level",
    "security_gate_triggered",
    "single_deduction",
    "total_category_deduction",
    "weighted_raw_score",
]
