"""Risk aggregation and scoring ports (BE-05 implementation)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from app.domain.models.aggregation import AggregationOutcome, ScoreInput
from app.domain.models.scanning import ScannerResult, ScanPolicy
from app.domain.models.scoring import ReadinessScore


@runtime_checkable
class RiskAggregator(Protocol):
    """Single authority for de-duplication and risk statistics.

    BE-04 merges engine-level duplicates (gitleaks vs custom rule) inside the
    security scanner; BE-05 only performs the global, cross-scanner merge. Both
    use :func:`app.domain.rules.canonical.build_fingerprint`, so the final
    ``AggregationOutcome`` is the only authoritative risk result of a report.
    """

    aggregator_id: str
    version: str

    def aggregate(
        self,
        results: Sequence[ScannerResult],
        policy: ScanPolicy,
    ) -> AggregationOutcome: ...


@runtime_checkable
class ScoreEngine(Protocol):
    """Deterministic scoring. No database, network or AI dependencies."""

    engine_id: str
    version: str

    def score(self, score_input: ScoreInput) -> ReadinessScore: ...


__all__ = ["RiskAggregator", "ScoreEngine"]
