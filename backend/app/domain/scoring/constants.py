"""Frozen scoring constants (single source of truth).

Changing any value here changes every score and therefore invalidates
``SCORING_VERSION``. This file is owned by BE-01 and frozen after handover.
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import ROUND_HALF_UP, Decimal
from types import MappingProxyType
from typing import Final

from app.domain.enums import Confidence, ReadinessLevel, RiskCategory, Severity

WEIGHT_COMPLETENESS: Final[Decimal] = Decimal("0.30")
WEIGHT_PLATFORM: Final[Decimal] = Decimal("0.20")
WEIGHT_PORTABILITY: Final[Decimal] = Decimal("0.20")
WEIGHT_SECURITY: Final[Decimal] = Decimal("0.30")

#: Dimension weights, must sum to exactly 1.00.
CATEGORY_WEIGHTS: Final[Mapping[RiskCategory, Decimal]] = MappingProxyType(
    {
        RiskCategory.COMPLETENESS: WEIGHT_COMPLETENESS,
        RiskCategory.PLATFORM: WEIGHT_PLATFORM,
        RiskCategory.PORTABILITY: WEIGHT_PORTABILITY,
        RiskCategory.SECURITY: WEIGHT_SECURITY,
    }
)

#: Base deduction per severity, before the confidence factor.
BASE_DEDUCTIONS: Final[Mapping[Severity, Decimal]] = MappingProxyType(
    {
        Severity.CRITICAL: Decimal("40"),
        Severity.HIGH: Decimal("20"),
        Severity.MEDIUM: Decimal("8"),
        Severity.LOW: Decimal("3"),
        Severity.INFO: Decimal("0"),
    }
)

#: Confidence factors. LOW confidence never deducts points.
CONFIDENCE_FACTORS: Final[Mapping[Confidence, Decimal]] = MappingProxyType(
    {
        Confidence.HIGH: Decimal("1.0"),
        Confidence.MEDIUM: Decimal("0.5"),
        Confidence.LOW: Decimal("0.0"),
    }
)

#: A rule's accumulated deduction is capped at N x its highest single deduction.
MAX_SAME_RULE_MULTIPLIER: Final[Decimal] = Decimal("2")

#: Any HIGH-confidence CRITICAL security finding caps the final score here.
SECURITY_SCORE_CAP: Final[int] = 59

DIMENSION_INITIAL_SCORE: Final[Decimal] = Decimal("100")
MIN_FINAL_SCORE: Final[int] = 0
MAX_FINAL_SCORE: Final[int] = 100

#: Internal precision for deductions (2 dp) and ratio (4 dp).
DEDUCTION_QUANT: Final[Decimal] = Decimal("0.01")
RATIO_QUANT: Final[Decimal] = Decimal("0.0001")
WEIGHT_QUANT: Final[Decimal] = Decimal("0.0001")
SCORE_ROUNDING: Final[str] = ROUND_HALF_UP

#: Ordered thresholds: (minimum score, level).
READINESS_THRESHOLDS: Final[tuple[tuple[int, ReadinessLevel], ...]] = (
    (90, ReadinessLevel.READY),
    (75, ReadinessLevel.MOSTLY_READY),
    (60, ReadinessLevel.NEEDS_REMEDIATION),
    (0, ReadinessLevel.NOT_READY),
)


def readiness_level_for(score: int | None) -> ReadinessLevel:
    """Map a final score to a readiness level (``None`` -> UNKNOWN)."""
    if score is None:
        return ReadinessLevel.UNKNOWN
    if not MIN_FINAL_SCORE <= score <= MAX_FINAL_SCORE:
        raise ValueError(f"score must be within 0..100, got {score}")
    for minimum, level in READINESS_THRESHOLDS:
        if score >= minimum:
            return level
    return ReadinessLevel.NOT_READY


__all__ = [
    "BASE_DEDUCTIONS",
    "CATEGORY_WEIGHTS",
    "CONFIDENCE_FACTORS",
    "DEDUCTION_QUANT",
    "DIMENSION_INITIAL_SCORE",
    "MAX_FINAL_SCORE",
    "MAX_SAME_RULE_MULTIPLIER",
    "MIN_FINAL_SCORE",
    "RATIO_QUANT",
    "READINESS_THRESHOLDS",
    "SCORE_ROUNDING",
    "SECURITY_SCORE_CAP",
    "WEIGHT_COMPLETENESS",
    "WEIGHT_PLATFORM",
    "WEIGHT_PORTABILITY",
    "WEIGHT_QUANT",
    "WEIGHT_SECURITY",
    "readiness_level_for",
]
