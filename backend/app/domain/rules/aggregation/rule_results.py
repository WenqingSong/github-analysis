"""Deterministic merge of the per-scanner rule results.

``Report.rule_results`` must be unique by ``rule_id`` (CONTRACTS.md §3.7), while
aggregation must not drop any rule a scanner actually evaluated. Both are
satisfied by keeping the single strongest result per rule: a rule that failed
somewhere is never hidden by a passing duplicate.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from app.domain.enums import RiskCategory, RuleStatus
from app.domain.models.scanning import RuleResult, ScannerResult
from app.domain.rules.aggregation.merge import CATEGORY_ORDER, CONFIDENCE_RANK, SEVERITY_RANK

#: Lower is more significant; FAIL always wins over weaker outcomes.
_STATUS_PRIORITY: Final[dict[RuleStatus, int]] = {
    RuleStatus.FAIL: 0,
    RuleStatus.NOT_EVALUATED: 1,
    RuleStatus.PASS: 2,
    RuleStatus.NOT_APPLICABLE: 3,
}


def _rank(rule: RuleResult) -> tuple[int, int, str, str, int]:
    severity = SEVERITY_RANK[rule.severity] if rule.severity is not None else -1
    confidence = CONFIDENCE_RANK[rule.confidence] if rule.confidence is not None else -1
    return (
        _STATUS_PRIORITY[rule.status],
        -rule.evidence_count,
        f"{severity}:{confidence}",
        rule.message,
        rule.evidence_count,
    )


def merge_rule_results(results: Sequence[ScannerResult]) -> tuple[RuleResult, ...]:
    """One ``RuleResult`` per rule id, sorted by category then rule id.

    Conflicting categories for the same rule id mean the scanners disagree about
    what the rule measures; that is invalid input and raises ``ValueError``.
    """
    best: dict[str, RuleResult] = {}
    categories: dict[str, RiskCategory] = {}
    for result in results:
        for rule in result.rule_results:
            known = categories.setdefault(rule.rule_id, rule.category)
            if known is not rule.category:
                raise ValueError(
                    f"rule {rule.rule_id} reported category {rule.category.value} by "
                    f"{result.scanner_id}, but {known.value} elsewhere"
                )
            current = best.get(rule.rule_id)
            if current is None or _rank(rule) < _rank(current):
                best[rule.rule_id] = rule
    return tuple(
        sorted(best.values(), key=lambda rule: (CATEGORY_ORDER[rule.category], rule.rule_id))
    )


__all__ = ["merge_rule_results"]
