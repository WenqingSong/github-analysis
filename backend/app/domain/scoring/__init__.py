"""Scoring constants (frozen) and reference deduction helpers.

BE-05 may add modules under ``domain/scoring/`` but must not modify
``constants.py`` or ``deduction.py``.
"""

from __future__ import annotations

from app.domain.scoring.constants import (
    BASE_DEDUCTIONS,
    CATEGORY_WEIGHTS,
    CONFIDENCE_FACTORS,
    DEDUCTION_QUANT,
    DIMENSION_INITIAL_SCORE,
    MAX_FINAL_SCORE,
    MAX_SAME_RULE_MULTIPLIER,
    MIN_FINAL_SCORE,
    RATIO_QUANT,
    READINESS_THRESHOLDS,
    SCORE_ROUNDING,
    SECURITY_SCORE_CAP,
    WEIGHT_QUANT,
    readiness_level_for,
)
from app.domain.scoring.deduction import (
    cap_rule_deduction,
    dimension_score,
    effective_weights,
    evidence_identity_digest,
    finalize_score,
    readiness_level,
    security_gate_triggered,
    single_deduction,
    total_category_deduction,
    weighted_raw_score,
)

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
    "WEIGHT_QUANT",
    "cap_rule_deduction",
    "dimension_score",
    "effective_weights",
    "evidence_identity_digest",
    "finalize_score",
    "readiness_level",
    "readiness_level_for",
    "security_gate_triggered",
    "single_deduction",
    "total_category_deduction",
    "weighted_raw_score",
]
