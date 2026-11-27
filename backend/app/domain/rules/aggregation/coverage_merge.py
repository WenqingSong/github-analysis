"""Report level coverage derived from the per-scanner contributions.

Each ``CoverageContribution`` describes *one scanner's own scope*: a completeness
scanner legitimately plans a handful of manifests and README files while a secret
scanner plans the whole text inventory. File counts are therefore merged, never
summed (summing would multiply the repository by the number of scanners):

* ``eligible_files`` = widest scope any scanner took (``max`` of considered);
* ``unscanned_files`` = worst hole any scanner left (``max`` of unscanned), so a
  single engine that skipped files makes the report partial;
* ``scanned_files`` = ``eligible - unscanned`` (keeps the frozen identity);
* ``excluded_files`` = inventory level exclusion count (``max``).

Consequence: ``total_files`` is a *lower bound* on the repository inventory,
because the port does not expose the inventory to the aggregator. The resulting
ratio answers the question the score depends on -- "was all work the scanners
intended to do actually done?" -- rather than "how big is the repository".
"""

from __future__ import annotations

from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal
from typing import Final

from app.domain.enums import CoverageStatus, EngineStatus, RuleStatus, ScannerStatus
from app.domain.models.scanning import CoverageContribution, ScannerResult
from app.domain.models.scoring import ScanCoverage
from app.domain.scoring.constants import RATIO_QUANT

#: Worst-wins ordering for merged engine health.
_ENGINE_STATUS_RANK: Final[dict[EngineStatus, int]] = {
    EngineStatus.OK: 0,
    EngineStatus.SKIPPED: 1,
    EngineStatus.DEGRADED: 2,
    EngineStatus.UNAVAILABLE: 3,
    EngineStatus.FAILED: 4,
}

#: Scanner statuses that still allow a complete coverage claim.
_CLEAN_SCANNER_STATUSES: Final[frozenset[ScannerStatus]] = frozenset(
    {ScannerStatus.success, ScannerStatus.skipped}
)


def _merge_engine_statuses(
    contributions: Sequence[CoverageContribution],
) -> dict[str, EngineStatus]:
    merged: dict[str, EngineStatus] = {}
    for contribution in contributions:
        for name, status in contribution.engine_statuses.items():
            current = merged.get(name)
            if current is None or _ENGINE_STATUS_RANK[status] > _ENGINE_STATUS_RANK[current]:
                merged[name] = status
    return dict(sorted(merged.items()))


def _merge_skipped_reasons(contributions: Sequence[CoverageContribution]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for contribution in contributions:
        for reason, count in contribution.skipped_reasons.items():
            merged[reason] = max(merged.get(reason, 0), count)
    return dict(sorted(merged.items()))


def _limitations(results: Sequence[ScannerResult]) -> tuple[str, ...]:
    """Declared limitations plus derived markers for degraded work.

    A ``NOT_EVALUATED`` rule is a hole in the scan, not a rule that does not
    apply, so it is always surfaced (CONTRACTS.md §2.1).
    """
    limitations = {item for result in results for item in result.coverage.limitations}
    for result in results:
        if result.status not in _CLEAN_SCANNER_STATUSES:
            limitations.add(f"scanner:{result.scanner_id}:{result.status.value}")
        for rule in result.rule_results:
            if rule.status is RuleStatus.NOT_EVALUATED:
                limitations.add(f"rule:{rule.rule_id}:{rule.status.value}")
    return tuple(sorted(limitations))


def _coverage_status(
    results: Sequence[ScannerResult],
    *,
    eligible_files: int,
    unscanned_files: int,
    engine_statuses: dict[str, EngineStatus],
) -> CoverageStatus:
    if eligible_files == 0:
        # Nothing eligible means coverage cannot be asserted at all; never let an
        # empty scan look complete (that would silently produce a 100 score).
        return CoverageStatus.FAILED
    engines_ok = all(status is EngineStatus.OK for status in engine_statuses.values())
    rules_not_evaluated = any(
        rule.status is RuleStatus.NOT_EVALUATED
        for result in results
        for rule in result.rule_results
    )
    degraded_scanner = any(result.status not in _CLEAN_SCANNER_STATUSES for result in results)
    if unscanned_files == 0 and engines_ok and not rules_not_evaluated and not degraded_scanner:
        return CoverageStatus.COMPLETE
    if not any(result.is_usable for result in results):
        return CoverageStatus.FAILED
    return CoverageStatus.PARTIAL


def merge_coverage(results: Sequence[ScannerResult]) -> ScanCoverage:
    """Combine scanner contributions into the report level ``ScanCoverage``."""
    contributions = [result.coverage for result in results]
    excluded_files = max((item.files_excluded for item in contributions), default=0)
    eligible_files = max((item.files_considered for item in contributions), default=0)
    worst_unscanned = max((item.files_unscanned for item in contributions), default=0)
    unscanned_files = min(worst_unscanned, eligible_files)
    scanned_files = eligible_files - unscanned_files
    engine_statuses = _merge_engine_statuses(contributions)
    ratio = Decimal(scanned_files) / Decimal(eligible_files) if eligible_files else Decimal("0")
    return ScanCoverage(
        status=_coverage_status(
            results,
            eligible_files=eligible_files,
            unscanned_files=unscanned_files,
            engine_statuses=engine_statuses,
        ),
        total_files=eligible_files + excluded_files,
        eligible_files=eligible_files,
        scanned_files=scanned_files,
        excluded_files=excluded_files,
        unscanned_files=unscanned_files,
        coverage_ratio=ratio.quantize(RATIO_QUANT, rounding=ROUND_HALF_UP),
        skipped_reasons=_merge_skipped_reasons(contributions),
        limitations=_limitations(results),
        engine_statuses=engine_statuses,
    )


__all__ = ["merge_coverage"]
