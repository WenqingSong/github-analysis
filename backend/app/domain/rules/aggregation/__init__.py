"""Global risk aggregation (BE-05).

Entry point: :class:`DefaultRiskAggregator`, which implements the frozen
:class:`~app.domain.ports.scoring.RiskAggregator` port.

Pipeline (``aggregate``):

1. validate the scanner output (unique entity ids, policy limits, rule categories);
2. group findings by ``fingerprint`` - never by UUID, never by file alone;
3. merge each group: severity/confidence conflict resolution, evidence union of at
   most :data:`MAX_EVIDENCE_PER_FINDING` entries, de-duplicated occurrence count,
   source union, retained entity id;
4. record ``finding_id_map`` (pre-merge id -> retained id) so AI advice and
   exports keep resolving every original reference;
5. sort findings (severity -> confidence -> path -> rule -> fingerprint) and rule
   results (category -> rule id);
6. build ``RiskSummary`` and the report level ``ScanCoverage``.

Every step is a pure function of the input *set*, so the scan order cannot change
the outcome.
"""

from __future__ import annotations

from app.domain.rules.aggregation.aggregator import (
    AGGREGATOR_ID,
    AGGREGATOR_VERSION,
    DefaultRiskAggregator,
)
from app.domain.rules.aggregation.coverage_merge import merge_coverage
from app.domain.rules.aggregation.merge import (
    CATEGORY_ORDER,
    CONFIDENCE_RANK,
    MAX_EVIDENCE_PER_FINDING,
    SEVERITY_RANK,
    evidence_identity,
    finding_path,
    merge_findings,
    merge_occurrences,
    merge_sources,
    preference_key,
    sort_findings,
    unique_evidence,
)
from app.domain.rules.aggregation.rule_results import merge_rule_results
from app.domain.rules.aggregation.summary import build_risk_summary

__all__ = [
    "AGGREGATOR_ID",
    "AGGREGATOR_VERSION",
    "CATEGORY_ORDER",
    "CONFIDENCE_RANK",
    "MAX_EVIDENCE_PER_FINDING",
    "SEVERITY_RANK",
    "DefaultRiskAggregator",
    "build_risk_summary",
    "evidence_identity",
    "finding_path",
    "merge_coverage",
    "merge_findings",
    "merge_occurrences",
    "merge_rule_results",
    "merge_sources",
    "preference_key",
    "sort_findings",
    "unique_evidence",
]
