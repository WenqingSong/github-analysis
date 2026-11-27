"""Builders local to the scoring tests."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from decimal import Decimal
from uuid import UUID

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.aggregation import ScoreInput
from app.domain.models.risk import Finding
from app.domain.models.scanning import RuleResult
from app.domain.models.scoring import ReadinessScore, ScanCoverage
from app.domain.scoring.engine import DefaultScoreEngine
from tests.factories import make_coverage, make_finding

_NAMESPACE = uuid.UUID("8f14e45f-ceea-467a-9a3b-6c2a1f2b3c4d")

ENGINE = DefaultScoreEngine()

DEFAULT_PATH = "app/main.py"


def finding_id(seed: str) -> UUID:
    return uuid.uuid5(_NAMESPACE, seed)


def finding(
    rule_id: str,
    *,
    category: RiskCategory,
    severity: Severity,
    confidence: Confidence,
    path: str = DEFAULT_PATH,
    occurrences: int = 1,
) -> Finding:
    return make_finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        title=f"{rule_id} risk",
        path=path,
        occurrence_count=occurrences,
        finding_id=finding_id(
            f"{rule_id}:{category.value}:{severity.value}:{confidence.value}:{occurrences}:{path}"
        ),
    )


def findings_from(
    category: RiskCategory,
    rules: Sequence[tuple[str, Severity, Confidence]],
    *,
    path: str = DEFAULT_PATH,
) -> list[Finding]:
    return [
        finding(rule_id, category=category, severity=severity, confidence=confidence, path=path)
        for rule_id, severity, confidence in rules
    ]


def evaluate(
    findings: Sequence[Finding] = (),
    *,
    applicability: dict[RiskCategory, bool] | None = None,
    coverage: ScanCoverage | None = None,
    rule_results: Sequence[RuleResult] = (),
) -> ReadinessScore:
    return ENGINE.score(
        ScoreInput(
            findings=tuple(findings),
            rule_results=tuple(rule_results),
            coverage=coverage if coverage is not None else make_coverage(),
            applicability=(
                applicability if applicability is not None else dict.fromkeys(RiskCategory, True)
            ),
        )
    )


def dimension(score: ReadinessScore, category: RiskCategory):
    return next(item for item in score.dimensions if item.category is category)


def deductions_by_category(score: ReadinessScore) -> dict[RiskCategory, Decimal]:
    totals = dict.fromkeys(RiskCategory, Decimal("0"))
    for detail in score.deductions:
        totals[detail.category] += detail.applied_deduction
    return totals


__all__ = [
    "ENGINE",
    "deductions_by_category",
    "dimension",
    "evaluate",
    "finding",
    "finding_id",
    "findings_from",
]
