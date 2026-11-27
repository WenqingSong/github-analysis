"""A04 — deterministic scoring and deduction semantics (CONTRACTS §5).

The expected values below are computed independently from the frozen formula,
never by calling the engine's helper functions.
"""

from __future__ import annotations

import random
from decimal import ROUND_HALF_UP, Decimal
from uuid import uuid4

import pytest

from app.domain.enums import (
    Confidence,
    CoverageStatus,
    EngineStatus,
    ReadinessLevel,
    RiskCategory,
    RuleStatus,
    Severity,
)
from app.domain.models.aggregation import ScoreInput
from app.domain.models.risk import Evidence, Finding
from app.domain.models.scanning import RuleResult, ScanPolicy
from app.domain.models.scoring import ScanCoverage
from app.domain.rules.aggregation import DefaultRiskAggregator
from app.domain.scoring.deduction import finalize_score, readiness_level
from app.domain.scoring.engine import DefaultScoreEngine

BASE = {
    Severity.CRITICAL: Decimal("40"),
    Severity.HIGH: Decimal("20"),
    Severity.MEDIUM: Decimal("8"),
    Severity.LOW: Decimal("3"),
    Severity.INFO: Decimal("0"),
}
COEF = {
    Confidence.HIGH: Decimal("1.0"),
    Confidence.MEDIUM: Decimal("0.5"),
    Confidence.LOW: Decimal("0"),
}
WEIGHTS = {
    RiskCategory.COMPLETENESS: Decimal("0.30"),
    RiskCategory.PLATFORM: Decimal("0.20"),
    RiskCategory.PORTABILITY: Decimal("0.20"),
    RiskCategory.SECURITY: Decimal("0.30"),
}
ENGINE = DefaultScoreEngine()


def _coverage(**overrides) -> ScanCoverage:
    values = {
        "status": CoverageStatus.COMPLETE,
        "total_files": 10,
        "eligible_files": 10,
        "scanned_files": 10,
        "excluded_files": 0,
        "unscanned_files": 0,
        "coverage_ratio": Decimal("1"),
        "engine_statuses": {"builtin": EngineStatus.OK, "gitleaks": EngineStatus.OK},
    }
    values.update(overrides)
    return ScanCoverage(**values)


def _finding(
    rule_id: str,
    category: RiskCategory,
    severity: Severity,
    confidence: Confidence,
    *,
    occurrences: int = 1,
    fingerprint: str | None = None,
) -> Finding:
    return Finding(
        id=uuid4(),
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        title=f"{rule_id} finding",
        description=f"{rule_id} description",
        evidence=(Evidence(file_path="app/main.py", start_line=1),),
        fingerprint=fingerprint or uuid4().hex[:32],
        occurrence_count=occurrences,
        sources=("BUILTIN_RULE",),
    )


def _all_applicable() -> dict[RiskCategory, bool]:
    return dict.fromkeys(RiskCategory, True)


def _score(findings, *, applicability=None, coverage=None, rule_results=()):
    return ENGINE.score(
        ScoreInput(
            findings=tuple(findings),
            rule_results=tuple(rule_results),
            coverage=coverage or _coverage(),
            applicability=applicability or _all_applicable(),
        )
    )


def _expected_raw(per_category: dict[RiskCategory, Decimal], applicable=None) -> Decimal:
    """Weighted score with the frozen renormalisation for inapplicable dimensions."""
    applicable = applicable or _all_applicable()
    active = [category for category in WEIGHTS if applicable.get(category, True)]
    total_weight = sum(WEIGHTS[category] for category in active)
    raw = Decimal("0")
    for category in active:
        effective = (WEIGHTS[category] / total_weight).quantize(Decimal("0.0001"), ROUND_HALF_UP)
        score = max(Decimal("100") - per_category.get(category, Decimal("0")), Decimal("0"))
        raw += effective * score
    return raw


def _deduction(findings) -> dict[RiskCategory, Decimal]:
    """Reference implementation of §5.2 steps 2-4 (whole set, cap after max)."""
    buckets: dict[tuple[RiskCategory, str], list[Decimal]] = {}
    for finding in findings:
        unit = (BASE[finding.severity] * COEF[finding.confidence]).quantize(
            Decimal("0.01"), ROUND_HALF_UP
        )
        for _ in range(finding.occurrence_count):
            buckets.setdefault((finding.category, finding.rule_id), []).append(unit)
    totals: dict[RiskCategory, Decimal] = dict.fromkeys(RiskCategory, Decimal("0"))
    for (category, _rule), values in buckets.items():
        totals[category] += min(sum(values), Decimal("2") * max(values))
    return totals


# ---------------------------------------------------------------------------
# The five independently computed samples required by the brief
# ---------------------------------------------------------------------------
def test_sample_one_high_high_completeness():
    score = _score([_finding("CMP-001", RiskCategory.COMPLETENESS, Severity.HIGH, Confidence.HIGH)])
    assert score.deductions[0].applied_deduction == Decimal("20.00")
    assert {d.category: d.score for d in score.dimensions}[RiskCategory.COMPLETENESS] == Decimal(
        "80.00"
    )
    assert score.raw_score == Decimal("94")
    assert score.final_score == 94
    assert score.readiness_level is ReadinessLevel.READY


def test_sample_two_critical_security_triggers_the_gate():
    score = _score([_finding("SEC-001", RiskCategory.SECURITY, Severity.CRITICAL, Confidence.HIGH)])
    assert score.security_gate_triggered is True
    assert "capped at 59" in (score.security_gate_reason or "")
    assert score.raw_score == Decimal("88")
    assert score.final_score == 59
    assert score.readiness_level is ReadinessLevel.NOT_READY


def test_sample_three_same_rule_cap_is_twice_the_highest_unit():
    findings = [
        _finding("CMP-004", RiskCategory.COMPLETENESS, Severity.HIGH, Confidence.HIGH)
        for _ in range(3)
    ]
    score = _score(findings)
    detail = score.deductions[0]
    assert detail.unit_deduction == Decimal("20.00")
    assert detail.raw_deduction == Decimal("60.00")
    assert detail.applied_deduction == Decimal("40.00")
    assert detail.capped is True
    assert detail.occurrence_count == 3
    assert {d.category: d.score for d in score.dimensions}[RiskCategory.COMPLETENESS] == Decimal(
        "60.00"
    )
    assert score.raw_score == Decimal("88")


def test_sample_four_medium_confidence_and_half_up_rounding():
    findings = [
        _finding("CMP-002", RiskCategory.COMPLETENESS, Severity.MEDIUM, Confidence.MEDIUM)
        for _ in range(2)
    ]
    score = _score(findings)
    # unit = 8 * 0.5 = 4.00, raw 8.00 (cap 8.00) -> completeness 92
    assert score.deductions[0].unit_deduction == Decimal("4.00")
    assert score.raw_score == Decimal("97.6")
    assert score.final_score == 98  # ROUND_HALF_UP on 97.6


def test_sample_five_inapplicable_dimensions_are_renormalised():
    applicability = {
        RiskCategory.COMPLETENESS: True,
        RiskCategory.PLATFORM: False,
        RiskCategory.PORTABILITY: False,
        RiskCategory.SECURITY: True,
    }
    score = _score(
        [_finding("CMP-001", RiskCategory.COMPLETENESS, Severity.HIGH, Confidence.HIGH)],
        applicability=applicability,
    )
    weights = {d.category: d.effective_weight for d in score.dimensions}
    assert weights[RiskCategory.COMPLETENESS] == Decimal("0.5")
    assert weights[RiskCategory.SECURITY] == Decimal("0.5")
    assert weights[RiskCategory.PLATFORM] == Decimal("0")
    assert sum(weights.values()) == Decimal("1.0")
    assert score.raw_score == Decimal("90")
    assert score.final_score == 90


# ---------------------------------------------------------------------------
# Rules of the formula
# ---------------------------------------------------------------------------
def test_low_confidence_never_deducts_and_never_triggers_the_gate():
    score = _score([_finding("SEC-008", RiskCategory.SECURITY, Severity.CRITICAL, Confidence.LOW)])
    assert score.deductions[0].applied_deduction == Decimal("0.00")
    assert score.security_gate_triggered is False
    assert score.final_score == 100


def test_gate_requires_security_critical_and_high_confidence():
    not_security = _score(
        [_finding("CMP-001", RiskCategory.COMPLETENESS, Severity.CRITICAL, Confidence.HIGH)]
    )
    medium_confidence = _score(
        [_finding("SEC-001", RiskCategory.SECURITY, Severity.CRITICAL, Confidence.MEDIUM)]
    )
    assert not_security.security_gate_triggered is False
    assert medium_confidence.security_gate_triggered is False
    assert medium_confidence.final_score > 59


def test_two_rules_in_one_dimension_are_capped_independently():
    findings = [
        _finding("CMP-001", RiskCategory.COMPLETENESS, Severity.HIGH, Confidence.HIGH),
        _finding("CMP-001", RiskCategory.COMPLETENESS, Severity.HIGH, Confidence.HIGH),
        _finding("CMP-001", RiskCategory.COMPLETENESS, Severity.HIGH, Confidence.HIGH),
        _finding("CMP-004", RiskCategory.COMPLETENESS, Severity.MEDIUM, Confidence.HIGH),
        _finding("CMP-004", RiskCategory.COMPLETENESS, Severity.MEDIUM, Confidence.HIGH),
    ]
    score = _score(findings)
    reference = _deduction(findings)
    assert reference[RiskCategory.COMPLETENESS] == Decimal("56")
    assert {d.category: d.deduction for d in score.dimensions}[
        RiskCategory.COMPLETENESS
    ] == Decimal("56.00")
    assert score.raw_score == _expected_raw(reference)
    assert score.final_score == 83


def test_score_is_independent_of_input_order():
    findings = [
        _finding("CMP-001", RiskCategory.COMPLETENESS, Severity.HIGH, Confidence.HIGH),
        _finding("PLT-001", RiskCategory.PLATFORM, Severity.LOW, Confidence.MEDIUM),
        _finding("PTH-004", RiskCategory.PORTABILITY, Severity.HIGH, Confidence.HIGH),
        _finding("SEC-009", RiskCategory.SECURITY, Severity.CRITICAL, Confidence.MEDIUM),
        _finding("CMP-004", RiskCategory.COMPLETENESS, Severity.MEDIUM, Confidence.MEDIUM),
    ]
    baseline = _score(findings).model_dump()
    for seed in range(6):
        shuffled = list(findings)
        random.Random(seed).shuffle(shuffled)
        assert _score(shuffled).model_dump() == baseline

    reference = _deduction(findings)
    assert _score(findings).raw_score == _expected_raw(reference)


def test_dedup_by_fingerprint_happens_once_and_keeps_the_worst_grade():
    from app.domain.models.scanning import ScannerResult

    fingerprint = "a" * 32
    mild = _finding(
        "SEC-001",
        RiskCategory.SECURITY,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        fingerprint=fingerprint,
    )
    severe = _finding(
        "SEC-001",
        RiskCategory.SECURITY,
        Severity.CRITICAL,
        Confidence.HIGH,
        fingerprint=fingerprint,
    )
    aggregator = DefaultRiskAggregator()
    outcome = aggregator.aggregate(
        [
            ScannerResult(
                scanner_id="security",
                scanner_version="1.0.0",
                category=RiskCategory.SECURITY,
                status="partial",
                findings=(mild,),
            ),
            ScannerResult(
                scanner_id="security",
                scanner_version="1.0.0",
                category=RiskCategory.SECURITY,
                status="partial",
                findings=(severe,),
            ),
        ],
        ScanPolicy(
            version="1.0.0",
            max_archive_bytes=1,
            max_extracted_bytes=1,
            max_files=100,
            max_file_bytes=1,
            max_text_bytes=1,
            timeout_seconds=10,
            max_concurrent=1,
            max_queued=1,
        ),
    )
    assert len(outcome.findings) == 1
    merged = outcome.findings[0]
    assert merged.severity is Severity.CRITICAL
    assert merged.confidence is Confidence.HIGH
    assert outcome.deduplicated_count == 1
    score = _score(outcome.findings)
    assert score.security_gate_triggered is True
    assert score.final_score == 59


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("89.4", 89),
        ("89.5", 90),
        ("74.5", 75),
        ("59.5", 60),
        ("0.4", 0),
        ("100.0", 100),
    ],
)
def test_round_half_up_and_level_boundaries(raw, expected):
    assert finalize_score(Decimal(raw)) == expected


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (100, ReadinessLevel.READY),
        (90, ReadinessLevel.READY),
        (89, ReadinessLevel.MOSTLY_READY),
        (75, ReadinessLevel.MOSTLY_READY),
        (74, ReadinessLevel.NEEDS_REMEDIATION),
        (60, ReadinessLevel.NEEDS_REMEDIATION),
        (59, ReadinessLevel.NOT_READY),
        (0, ReadinessLevel.NOT_READY),
        (None, ReadinessLevel.UNKNOWN),
    ],
)
def test_readiness_level_table(score, level):
    assert readiness_level(score) is level


def test_partial_coverage_never_produces_a_score():
    coverage = _coverage(
        status=CoverageStatus.PARTIAL,
        total_files=10,
        eligible_files=10,
        scanned_files=9,
        excluded_files=0,
        unscanned_files=1,
        coverage_ratio=Decimal("0.9"),
        engine_statuses={"builtin": EngineStatus.OK, "gitleaks": EngineStatus.DEGRADED},
    )
    score = _score(
        [_finding("SEC-001", RiskCategory.SECURITY, Severity.CRITICAL, Confidence.HIGH)],
        coverage=coverage,
    )
    assert score.provisional is True
    assert score.raw_score is None
    assert score.final_score is None
    assert score.readiness_level is ReadinessLevel.UNKNOWN
    # The gate is still reported: a leaked key matters even without a score.
    assert score.security_gate_triggered is True


def test_not_evaluated_rule_makes_the_score_provisional():
    rule_result = RuleResult(
        rule_id="SEC-010",
        category=RiskCategory.SECURITY,
        status=RuleStatus.NOT_EVALUATED,
        message="gitleaks unavailable",
    )
    score = _score([], rule_results=[rule_result])
    assert score.provisional is True
    assert score.final_score is None


def test_no_applicable_dimension_is_never_a_hundred():
    score = _score(
        [],
        applicability=dict.fromkeys(RiskCategory, False),
    )
    assert score.provisional is True
    assert score.final_score is None
    assert score.readiness_level is ReadinessLevel.UNKNOWN


def test_deduction_details_reference_their_findings():
    findings = [
        _finding("PTH-001", RiskCategory.PORTABILITY, Severity.HIGH, Confidence.HIGH),
        _finding("PTH-001", RiskCategory.PORTABILITY, Severity.HIGH, Confidence.HIGH),
    ]
    score = _score(findings)
    detail = score.deductions[0]
    assert set(detail.finding_ids) == {finding.id for finding in findings}
    assert detail.applied_deduction == min(Decimal("40.00"), Decimal("2") * detail.unit_deduction)
    assert detail.capped is False
