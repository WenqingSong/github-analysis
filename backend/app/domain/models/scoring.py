"""Scoring and coverage value objects with self-consistency validation."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from typing import Annotated, Self
from uuid import UUID

from pydantic import Field, model_validator

from app.domain.enums import (
    Confidence,
    CoverageStatus,
    EngineStatus,
    ReadinessLevel,
    RiskCategory,
    Severity,
)
from app.domain.models.common import (
    DomainModel,
    FixedDecimal,
    NonNegativeDecimal,
    RatioDecimal,
    UnitIntervalDecimal,
)
from app.domain.scoring.constants import (
    CATEGORY_WEIGHTS,
    DIMENSION_INITIAL_SCORE,
    MAX_FINAL_SCORE,
    MAX_SAME_RULE_MULTIPLIER,
    MIN_FINAL_SCORE,
    SECURITY_SCORE_CAP,
    readiness_level_for,
)

_SCORE_TOLERANCE = Decimal("0.0002")


def _quantize_score(value: Decimal) -> int:
    return int(value.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


class ScanCoverage(DomainModel):
    """Coverage of one report.

    Field semantics (authoritative, see CONTRACTS.md):

    * ``total_files`` = ``eligible_files + excluded_files``
    * ``eligible_files`` = ``scanned_files + unscanned_files``
    * ``coverage_ratio`` = ``scanned_files / eligible_files`` (0 when no eligible file)
    """

    status: CoverageStatus
    total_files: int = Field(ge=0)
    eligible_files: int = Field(ge=0)
    scanned_files: int = Field(ge=0)
    excluded_files: int = Field(ge=0)
    unscanned_files: int = Field(ge=0)
    coverage_ratio: RatioDecimal
    skipped_reasons: dict[str, int] = Field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    engine_statuses: dict[str, EngineStatus] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_coverage(self) -> Self:
        if self.total_files != self.eligible_files + self.excluded_files:
            raise ValueError("total_files must equal eligible_files + excluded_files")
        if self.eligible_files != self.scanned_files + self.unscanned_files:
            raise ValueError("eligible_files must equal scanned_files + unscanned_files")
        if any(count < 0 for count in self.skipped_reasons.values()):
            raise ValueError("skipped_reasons counts must be non-negative")
        expected = (
            Decimal(self.scanned_files) / Decimal(self.eligible_files)
            if self.eligible_files
            else Decimal("0")
        )
        if abs(expected - Decimal(self.coverage_ratio)) > _SCORE_TOLERANCE:
            raise ValueError(f"coverage_ratio must be {expected}")
        if self.status is CoverageStatus.COMPLETE:
            if self.unscanned_files != 0:
                raise ValueError("COMPLETE coverage cannot contain unscanned files")
            unhealthy = {
                name: status
                for name, status in self.engine_statuses.items()
                if status is not EngineStatus.OK
            }
            if unhealthy:
                raise ValueError(f"COMPLETE coverage requires healthy engines, got {unhealthy}")
            if self.eligible_files == 0:
                raise ValueError("COMPLETE coverage requires at least one eligible file")
        return self

    @property
    def complete(self) -> bool:
        return self.status is CoverageStatus.COMPLETE


class DeductionDetail(DomainModel):
    """Audit trail for one rule inside one dimension."""

    rule_id: str = Field(min_length=1, max_length=120)
    rule_family: str = Field(min_length=1, max_length=160)
    category: RiskCategory
    severity: Severity
    confidence: Confidence
    occurrence_count: int = Field(ge=1)
    unit_deduction: NonNegativeDecimal
    raw_deduction: NonNegativeDecimal
    applied_deduction: NonNegativeDecimal
    capped: bool = False
    finding_ids: tuple[UUID, ...] = ()

    @model_validator(mode="after")
    def _check_deduction(self) -> Self:
        expected_applied = min(
            Decimal(self.raw_deduction),
            MAX_SAME_RULE_MULTIPLIER * Decimal(self.unit_deduction),
        )
        if abs(Decimal(self.applied_deduction) - expected_applied) > _SCORE_TOLERANCE:
            raise ValueError(
                f"applied_deduction must be {expected_applied} "
                f"(raw={self.raw_deduction}, unit={self.unit_deduction})"
            )
        if self.capped != (Decimal(self.applied_deduction) < Decimal(self.raw_deduction)):
            raise ValueError("capped must be True exactly when the cap was applied")
        return self


class DimensionScore(DomainModel):
    category: RiskCategory
    applicable: bool = True
    weight: UnitIntervalDecimal
    effective_weight: UnitIntervalDecimal
    deduction: NonNegativeDecimal
    score: FixedDecimal | None = None

    @model_validator(mode="after")
    def _check_dimension(self) -> Self:
        expected_weight = CATEGORY_WEIGHTS[self.category]
        if abs(Decimal(self.weight) - expected_weight) > _SCORE_TOLERANCE:
            raise ValueError(f"weight for {self.category.value} must be {expected_weight}")
        if self.applicable:
            if self.score is None:
                raise ValueError("applicable dimensions must declare a score")
            if Decimal(self.effective_weight) <= 0:
                raise ValueError("applicable dimensions must have a positive effective_weight")
            expected = max(DIMENSION_INITIAL_SCORE - Decimal(self.deduction), Decimal("0"))
            if abs(Decimal(self.score) - expected) > _SCORE_TOLERANCE:
                raise ValueError(f"score must be 100 - deduction ({expected}), floored at 0")
        else:
            if self.score is not None:
                raise ValueError("non-applicable dimensions must not declare a score")
            if Decimal(self.deduction) != 0:
                raise ValueError("non-applicable dimensions cannot deduct points")
            if Decimal(self.effective_weight) != 0:
                raise ValueError("non-applicable dimensions have zero effective weight")
        return self


class ReadinessScore(DomainModel):
    """Final scoring output.

    ``provisional=True`` means *no official score exists*: ``raw_score`` and
    ``final_score`` are ``None`` and ``readiness_level`` is ``UNKNOWN``.
    """

    raw_score: NonNegativeDecimal | None = None
    final_score: Annotated[int, Field(ge=MIN_FINAL_SCORE, le=MAX_FINAL_SCORE)] | None = None
    readiness_level: ReadinessLevel
    dimensions: tuple[DimensionScore, ...] = Field(min_length=1)
    deductions: tuple[DeductionDetail, ...] = ()
    security_gate_triggered: bool = False
    security_gate_reason: str | None = Field(default=None, max_length=500)
    provisional: bool = False

    @model_validator(mode="after")
    def _check_score(self) -> Self:
        categories = [dimension.category for dimension in self.dimensions]
        if len(set(categories)) != len(categories):
            raise ValueError("dimensions must not repeat a category")

        total_weight = sum((Decimal(d.weight) for d in self.dimensions), Decimal("0"))
        if abs(total_weight - Decimal("1")) > _SCORE_TOLERANCE:
            raise ValueError(f"dimension weights must sum to 1.00, got {total_weight}")

        applicable = [d for d in self.dimensions if d.applicable]
        if applicable:
            effective = sum((Decimal(d.effective_weight) for d in applicable), Decimal("0"))
            if abs(effective - Decimal("1")) > _SCORE_TOLERANCE:
                raise ValueError(f"effective weights must sum to 1.00, got {effective}")
        if not applicable and not self.provisional:
            raise ValueError("no applicable dimension must never produce a score")

        if self.security_gate_triggered and self.security_gate_reason is None:
            raise ValueError("security_gate_triggered requires security_gate_reason")
        if not self.security_gate_triggered and self.security_gate_reason is not None:
            raise ValueError("security_gate_reason requires security_gate_triggered")

        if self.provisional:
            if self.final_score is not None:
                raise ValueError("provisional scores must not expose final_score")
            if self.raw_score is not None:
                raise ValueError("provisional scores must not expose raw_score")
            if self.readiness_level is not ReadinessLevel.UNKNOWN:
                raise ValueError("provisional scores are UNKNOWN")
            return self

        if self.raw_score is None or self.final_score is None:
            raise ValueError("non-provisional scores require raw_score and final_score")
        if self.readiness_level is ReadinessLevel.UNKNOWN:
            raise ValueError("non-provisional scores must declare a concrete level")

        expected_raw = sum(
            (
                Decimal(d.effective_weight) * Decimal(d.score)
                for d in applicable
                if d.score is not None
            ),
            Decimal("0"),
        )
        if abs(expected_raw - Decimal(self.raw_score)) > Decimal("0.01"):
            raise ValueError(f"raw_score must equal the weighted sum ({expected_raw})")

        expected_final = _quantize_score(Decimal(self.raw_score))
        if self.security_gate_triggered:
            expected_final = min(expected_final, SECURITY_SCORE_CAP)
            if self.final_score > SECURITY_SCORE_CAP:
                raise ValueError("security gate caps final_score at 59")
        expected_final = min(max(expected_final, MIN_FINAL_SCORE), MAX_FINAL_SCORE)
        if self.final_score != expected_final:
            raise ValueError(f"final_score must be {expected_final}")

        expected_level = readiness_level_for(self.final_score)
        if self.readiness_level is not expected_level:
            raise ValueError(f"readiness_level must be {expected_level.value}")
        return self


__all__ = ["DeductionDetail", "DimensionScore", "ReadinessScore", "ScanCoverage"]
