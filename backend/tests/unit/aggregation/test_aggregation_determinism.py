"""Order independence: aggregation is a pure function of the input set.

Every permutation of the same scanner output (and of the findings inside each
scanner result) must produce byte-identical outcomes, including the retained
entity ids and the id map.
"""

from __future__ import annotations

import itertools
from collections.abc import Sequence

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.scanning import ScannerResult
from tests.unit.aggregation.support import aggregate, evidence_at, risk, scanner


def _sample_results() -> list[ScannerResult]:
    shared_a = risk(
        "SEC-AWS-KEY",
        evidence_hash="e" * 16,
        identity="line-2",
        evidence=(evidence_at(".env", 2, evidence_hash="e" * 16),),
    )
    shared_b = risk(
        "SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        confidence=Confidence.MEDIUM,
        evidence_hash="e" * 16,
        identity="line-6",
        evidence=(evidence_at(".env", 6, evidence_hash="e" * 16),),
    )
    readme = risk(
        "COMP-README-001",
        category=RiskCategory.COMPLETENESS,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        path="README.md",
        title="README missing",
    )
    build = risk(
        "COMP-BUILD-001",
        category=RiskCategory.COMPLETENESS,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        path="pyproject.toml",
        title="No build target declared",
    )
    path = risk(
        "PORT-ABS-PATH",
        category=RiskCategory.PORTABILITY,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        path="scripts/deploy.sh",
        title="Hardcoded absolute path",
    )
    return [
        scanner(RiskCategory.SECURITY, [shared_a, shared_b], scanner_id="security"),
        scanner(RiskCategory.COMPLETENESS, [readme, build], scanner_id="completeness"),
        scanner(RiskCategory.PORTABILITY, [path], scanner_id="portability"),
        scanner(RiskCategory.PLATFORM, scanner_id="platform"),
    ]


def test_every_scanner_permutation_yields_the_same_outcome() -> None:
    results = _sample_results()
    baseline = aggregate(results).model_dump()

    observed = {
        repr(aggregate(list(order)).model_dump()) for order in itertools.permutations(results)
    }

    assert len(observed) == 1
    assert observed.pop() == repr(baseline)


def test_every_finding_permutation_inside_a_scanner_yields_the_same_outcome() -> None:
    first = risk("SEC-AWS-KEY", evidence_hash="f" * 16, identity="a")
    second = risk(
        "SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_hash="f" * 16,
        identity="b",
    )
    third = risk("SEC-PRIVATE-KEY", title="private key", identity="c")
    items = [first, second, third]

    outcomes = {
        repr(aggregate([scanner(RiskCategory.SECURITY, list(order))]).model_dump())
        for order in itertools.permutations(items)
    }

    assert len(outcomes) == 1


def test_merged_outcome_is_stable_under_repeated_calls() -> None:
    results = _sample_results()

    payloads: Sequence[str] = [repr(aggregate(results).model_dump()) for _ in range(5)]

    assert len(set(payloads)) == 1


def test_retained_id_is_derived_from_the_worst_observation_not_the_input_order() -> None:
    low = risk(
        "SEC-AWS-KEY",
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        evidence_hash="a1" * 8,
        identity="low",
    )
    critical = risk(
        "SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_hash="a1" * 8,
        identity="critical",
    )

    for order in itertools.permutations([low, critical]):
        merged = aggregate([scanner(RiskCategory.SECURITY, list(order))]).findings[0]
        assert merged.id == critical.id
        assert merged.severity is Severity.CRITICAL
        assert merged.confidence is Confidence.HIGH
