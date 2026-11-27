"""Builders local to the aggregation tests.

They wrap the public factories so a test can express "same risk, different
evidence" or "same file, different rule" without repeating factory plumbing.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from uuid import UUID

from app.domain.enums import (
    Confidence,
    EngineStatus,
    FindingSource,
    RiskCategory,
    ScannerStatus,
    Severity,
)
from app.domain.models.aggregation import AggregationOutcome
from app.domain.models.risk import Evidence, Finding
from app.domain.models.scanning import RuleResult, ScannerResult
from app.domain.rules.aggregation import DefaultRiskAggregator
from tests.factories import (
    make_coverage_contribution,
    make_evidence,
    make_finding,
    make_scan_policy,
    make_scanner_result,
)

_NAMESPACE = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")
DEFAULT_POLICY = make_scan_policy()


def finding_id(seed: str) -> UUID:
    return uuid.uuid5(_NAMESPACE, seed)


def risk(
    rule_id: str = "SEC-DEFAULT",
    *,
    category: RiskCategory = RiskCategory.SECURITY,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    path: str | None = ".env",
    title: str = "fixture risk",
    evidence_hash: str | None = None,
    occurrences: int = 1,
    sources: tuple[FindingSource, ...] = (FindingSource.BUILTIN_RULE,),
    identity: str | None = None,
    evidence: Sequence[Evidence] | None = None,
    fingerprint: str | None = None,
) -> Finding:
    """One finding; ``identity`` keeps entity ids distinct without touching the fingerprint."""
    return make_finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        title=title,
        path=path,
        evidence_hash=evidence_hash,
        fingerprint=fingerprint,
        occurrence_count=occurrences,
        sources=sources,
        finding_id=finding_id(
            identity or f"{rule_id}:{path}:{title}:{severity.value}:{confidence.value}"
        ),
        evidence=evidence,
    )


def evidence_at(path: str, line: int, *, evidence_hash: str | None = None) -> Evidence:
    return make_evidence(path, start_line=line, evidence_hash=evidence_hash)


def scanner(
    category: RiskCategory,
    findings: Sequence[Finding] = (),
    *,
    scanner_id: str | None = None,
    rule_results: Sequence[RuleResult] = (),
    status: ScannerStatus = ScannerStatus.success,
    considered: int = 10,
    scanned: int | None = None,
    excluded: int = 0,
    engine_statuses: dict[str, EngineStatus] | None = None,
) -> ScannerResult:
    scanned_files = considered if scanned is None else scanned
    return make_scanner_result(
        scanner_id=scanner_id or f"{category.value.lower()}-scanner",
        category=category,
        findings=tuple(findings),
        rule_results=tuple(rule_results),
        coverage=make_coverage_contribution(
            files_considered=considered,
            files_scanned=scanned_files,
            files_unscanned=considered - scanned_files,
            excluded=excluded,
            engine_statuses=engine_statuses,
        ),
        status=status,
    )


def aggregate(results: Sequence[ScannerResult]) -> AggregationOutcome:
    return DefaultRiskAggregator().aggregate(tuple(results), DEFAULT_POLICY)


__all__ = [
    "DEFAULT_POLICY",
    "aggregate",
    "evidence_at",
    "finding_id",
    "risk",
    "scanner",
]
