"""Deterministic readiness scoring (BE-05).

Implements the frozen :class:`~app.domain.ports.scoring.ScoreEngine` port. The
arithmetic itself lives in :mod:`app.domain.scoring.deduction` (frozen, shared
with the contract tests); this module only decides *which* deductions apply and
assembles the audit trail, so there is exactly one scoring system.

Guarantees
----------
* pure: no database, network, clock, filesystem or AI access;
* ``Decimal`` only, never ``float``; the final integer uses ``ROUND_HALF_UP``
  exactly once (on the unrounded raw score, so no double rounding);
* order independent: findings are grouped through explicit total orders;
* a dimension is only excluded when the caller declares the *whole* dimension
  inapplicable -- absent findings never mean inapplicable;
* incomplete coverage (or a ``NOT_EVALUATED`` rule, or no applicable dimension)
  yields ``provisional=True`` with ``raw_score=None`` / ``final_score=None`` /
  ``UNKNOWN``; no official score is ever emitted for a partial scan.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from decimal import Decimal
from typing import Final

from app.core.versions import SCORING_VERSION
from app.domain.enums import (
    Confidence,
    CoverageStatus,
    ReadinessLevel,
    RiskCategory,
    RuleStatus,
    Severity,
)
from app.domain.models.aggregation import ScoreInput
from app.domain.models.risk import Finding
from app.domain.models.scoring import DeductionDetail, DimensionScore, ReadinessScore
from app.domain.rules.aggregation.merge import (
    CATEGORY_ORDER,
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    finding_path,
    preference_key,
    sort_findings,
)
from app.domain.rules.canonical import canonical_rule_family
from app.domain.scoring.constants import CATEGORY_WEIGHTS, SECURITY_SCORE_CAP
from app.domain.scoring.deduction import (
    cap_rule_deduction,
    dimension_score,
    effective_weights,
    finalize_score,
    readiness_level,
    security_gate_triggered,
    single_deduction,
    weighted_raw_score,
)

SCORE_ENGINE_ID: Final[str] = "default-score-engine"
SCORE_ENGINE_VERSION: Final[str] = SCORING_VERSION

ZERO: Final[Decimal] = Decimal("0")


def _unit(finding: Finding) -> Decimal:
    """Effective deduction of one occurrence (2 dp, frozen formula)."""
    return single_deduction(finding.severity, finding.confidence)


def _representative_key(finding: Finding) -> tuple[Decimal, int, int, str, str]:
    """Highest single deduction first, then worst severity, then stable identity."""
    return (
        -_unit(finding),
        SEVERITY_RANK[finding.severity],
        CONFIDENCE_RANK[finding.confidence],
        finding.rule_id,
        str(finding.id),
    )


def collect_deductions(findings: Iterable[Finding]) -> tuple[DeductionDetail, ...]:
    """Build one ``DeductionDetail`` per (dimension, rule family).

    The same rule family accumulating in the same dimension is capped at twice its
    highest single deduction (``cap_rule_deduction``); the cap is computed from the
    complete occurrence set, never incrementally, so the result cannot depend on
    the order in which findings arrive.
    """
    buckets: dict[tuple[RiskCategory, str], list[Finding]] = {}
    for finding in sort_findings(findings):
        family = canonical_rule_family(finding.rule_id) or finding.rule_id
        buckets.setdefault((finding.category, family), []).append(finding)

    details: list[DeductionDetail] = []
    for (category, family), group in buckets.items():
        ordered = sorted(group, key=preference_key)
        representative = min(ordered, key=_representative_key)
        values = tuple(
            _unit(finding) for finding in ordered for _ in range(finding.occurrence_count)
        )
        unit = max(values)
        raw = sum(values, ZERO)
        applied = cap_rule_deduction(list(values))
        details.append(
            DeductionDetail(
                rule_id=representative.rule_id,
                rule_family=family,
                category=category,
                severity=representative.severity,
                confidence=representative.confidence,
                occurrence_count=len(values),
                unit_deduction=unit,
                raw_deduction=raw,
                applied_deduction=applied,
                capped=applied < raw,
                finding_ids=tuple(finding.id for finding in ordered),
            )
        )
    details.sort(key=lambda detail: (CATEGORY_ORDER[detail.category], detail.rule_family))
    return tuple(details)


def resolve_applicability(score_input: ScoreInput) -> dict[RiskCategory, bool]:
    """Declared applicability, plus the one safe correction.

    A dimension that produced findings is applicable by definition: an observed
    risk is direct evidence the dimension applies. The reverse is never inferred
    here -- having no findings must not mark a dimension inapplicable, that is a
    decision for the orchestration layer based on the technology profile
    (CONTRACTS.md §5.3).
    """
    with_findings = {finding.category for finding in score_input.findings}
    return {
        category: bool(score_input.applicability.get(category, True)) or category in with_findings
        for category in RiskCategory
    }


def provisional_reason(
    score_input: ScoreInput,
    applicability: dict[RiskCategory, bool] | None = None,
) -> str | None:
    """Why no official score exists (``None`` when a score may be emitted)."""
    if score_input.coverage.status is not CoverageStatus.COMPLETE:
        return f"scan coverage is {score_input.coverage.status.value}"
    not_evaluated = sorted(
        {
            rule.rule_id
            for rule in score_input.rule_results
            if rule.status is RuleStatus.NOT_EVALUATED
        }
    )
    if not_evaluated:
        return "rules not evaluated: " + ", ".join(not_evaluated[:5])
    resolved = applicability if applicability is not None else resolve_applicability(score_input)
    if not any(resolved.values()):
        return "no applicable dimension"
    return None


def security_gate_reason(findings: Sequence[Finding]) -> str:
    """Explainable trigger description for the 59-point security cap."""
    triggering = [
        finding
        for finding in sort_findings(findings)
        if finding.category is RiskCategory.SECURITY
        and finding.severity is Severity.CRITICAL
        and finding.confidence is Confidence.HIGH
    ]
    labels = ", ".join(
        f"{finding.rule_id}@{finding_path(finding) or '-'}" for finding in triggering[:5]
    )
    suffix = "" if len(triggering) <= 5 else f", +{len(triggering) - 5} more"
    return (
        f"{len(triggering)} HIGH-confidence CRITICAL security finding(s): {labels}{suffix}; "
        f"final score capped at {SECURITY_SCORE_CAP}"
    )[:500]


class DefaultScoreEngine:
    """Frozen scoring contract implementation."""

    engine_id = SCORE_ENGINE_ID
    version = SCORE_ENGINE_VERSION

    def score(self, score_input: ScoreInput) -> ReadinessScore:
        deductions = collect_deductions(score_input.findings)
        deduction_by_category: dict[RiskCategory, Decimal] = dict.fromkeys(RiskCategory, ZERO)
        for detail in deductions:
            deduction_by_category[detail.category] += detail.applied_deduction

        applicability = resolve_applicability(score_input)
        weights = effective_weights(applicability)
        dimensions = tuple(
            DimensionScore(
                category=category,
                applicable=applicability[category],
                weight=CATEGORY_WEIGHTS[category],
                effective_weight=weights[category],
                deduction=deduction_by_category[category] if applicability[category] else ZERO,
                score=(
                    dimension_score(deduction_by_category[category])
                    if applicability[category]
                    else None
                ),
            )
            for category in RiskCategory
        )

        gate = security_gate_triggered(score_input.findings)
        gate_reason = security_gate_reason(score_input.findings) if gate else None

        if provisional_reason(score_input, applicability) is not None:
            # The gate flag is still reported: a leaked secret matters even when
            # the scan is too incomplete to produce an official score.
            return ReadinessScore(
                raw_score=None,
                final_score=None,
                readiness_level=ReadinessLevel.UNKNOWN,
                dimensions=dimensions,
                deductions=deductions,
                security_gate_triggered=gate,
                security_gate_reason=gate_reason,
                provisional=True,
            )

        raw = weighted_raw_score(dimensions)
        final = finalize_score(raw, security_gate=gate)
        return ReadinessScore(
            raw_score=raw,
            final_score=final,
            readiness_level=readiness_level(final),
            dimensions=dimensions,
            deductions=deductions,
            security_gate_triggered=gate,
            security_gate_reason=gate_reason,
            provisional=False,
        )


__all__ = [
    "SCORE_ENGINE_ID",
    "SCORE_ENGINE_VERSION",
    "DefaultScoreEngine",
    "collect_deductions",
    "provisional_reason",
    "resolve_applicability",
    "security_gate_reason",
]
