"""Authoritative global risk aggregation.

Implements the frozen :class:`~app.domain.ports.scoring.RiskAggregator` port:
many ``ScannerResult`` objects in, exactly one ``AggregationOutcome`` out. All
downstream consumers (scoring, persistence, AI advice, exports) must read the
outcome's findings, never the raw scanner output (CONTRACTS.md §7.3).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final
from uuid import UUID

from app.core.versions import ENGINE_VERSION
from app.domain.enums import RiskCategory
from app.domain.models.aggregation import AggregationOutcome
from app.domain.models.risk import Finding
from app.domain.models.scanning import ScannerResult, ScanPolicy
from app.domain.rules.aggregation.coverage_merge import merge_coverage
from app.domain.rules.aggregation.merge import merge_findings, sort_findings
from app.domain.rules.aggregation.rule_results import merge_rule_results
from app.domain.rules.aggregation.summary import build_risk_summary

AGGREGATOR_ID: Final[str] = "default-risk-aggregator"
AGGREGATOR_VERSION: Final[str] = ENGINE_VERSION


class DefaultRiskAggregator:
    """Merges scanner output by fingerprint; order independent.

    De-duplication key: ``Finding.fingerprint`` only. UUIDs are entity identities
    (they may change between scans and may be reused for a re-graded finding), so
    they are never used to decide equality -- they are only *mapped*.
    """

    aggregator_id = AGGREGATOR_ID
    version = AGGREGATOR_VERSION

    def aggregate(
        self,
        results: Sequence[ScannerResult],
        policy: ScanPolicy,
    ) -> AggregationOutcome:
        ordered_results = tuple(results)
        self._validate(ordered_results, policy)

        groups: dict[str, list[Finding]] = {}
        for result in ordered_results:
            for finding in result.findings:
                groups.setdefault(finding.fingerprint, []).append(finding)

        findings: list[Finding] = []
        finding_id_map: dict[UUID, UUID] = {}
        absorbed = 0
        # Sorted fingerprints make the merge itself order independent, not just
        # the final sort.
        for fingerprint in sorted(groups):
            merged, group_ids = merge_findings(groups[fingerprint])
            findings.append(merged)
            absorbed += len(group_ids) - 1
            for finding_id in group_ids:
                finding_id_map[finding_id] = merged.id

        ordered_findings = sort_findings(findings)
        return AggregationOutcome(
            findings=ordered_findings,
            rule_results=merge_rule_results(ordered_results),
            risk_summary=build_risk_summary(ordered_findings, deduplicated_count=absorbed),
            coverage=merge_coverage(ordered_results),
            finding_id_map=finding_id_map,
            deduplicated_count=absorbed,
            aggregator_version=self.version,
        )

    @staticmethod
    def _validate(results: Sequence[ScannerResult], policy: ScanPolicy) -> None:
        """Reject inputs that would make the outcome ambiguous or untraceable."""
        owners: dict[UUID, str] = {}
        categories: dict[str, RiskCategory] = {}
        for result in results:
            covered = result.coverage.files_considered + result.coverage.files_excluded
            if covered > policy.max_files:
                raise ValueError(
                    f"scanner {result.scanner_id} reports {covered} files, "
                    f"more than policy.max_files={policy.max_files}"
                )
            for finding in result.findings:
                owner = owners.setdefault(finding.id, finding.fingerprint)
                if owner != finding.fingerprint:
                    raise ValueError(
                        f"finding id {finding.id} is used for two different risks "
                        f"({owner} and {finding.fingerprint}); ids must be unique"
                    )
                # The category is part of the fingerprint material, so two
                # categories under one fingerprint mean the identity was not
                # built by ``canonical.build_fingerprint`` and cannot be trusted
                # for de-duplication.
                known_category = categories.setdefault(finding.fingerprint, finding.category)
                if known_category is not finding.category:
                    raise ValueError(
                        f"fingerprint {finding.fingerprint} is used for categories "
                        f"{known_category.value} and {finding.category.value}"
                    )


__all__ = ["AGGREGATOR_ID", "AGGREGATOR_VERSION", "DefaultRiskAggregator"]
