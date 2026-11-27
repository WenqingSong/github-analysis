"""Risk statistics over the authoritative (already merged) finding set."""

from __future__ import annotations

from collections.abc import Sequence

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.risk import Finding, RiskSummary


def build_risk_summary(findings: Sequence[Finding], *, deduplicated_count: int = 0) -> RiskSummary:
    """Count findings per severity/category with every enum key present."""
    by_severity = dict.fromkeys(Severity, 0)
    by_category = dict.fromkeys(RiskCategory, 0)
    for finding in findings:
        by_severity[finding.severity] += 1
        by_category[finding.category] += 1
    highest = next((severity for severity in Severity if by_severity[severity] > 0), None)
    return RiskSummary(
        total_findings=len(findings),
        by_severity=by_severity,
        by_category=by_category,
        highest_severity=highest,
        critical_high_confidence_count=sum(
            1
            for finding in findings
            if finding.severity is Severity.CRITICAL and finding.confidence is Confidence.HIGH
        ),
        deduplicated_count=deduplicated_count,
    )


__all__ = ["build_risk_summary"]
