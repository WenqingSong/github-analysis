"""Aggregation output and scoring input contracts (BE-05 boundary)."""

from __future__ import annotations

from typing import Self
from uuid import UUID

from pydantic import Field, model_validator

from app.domain.enums import RiskCategory
from app.domain.models.common import DomainModel
from app.domain.models.risk import Finding, RiskSummary
from app.domain.models.scanning import RuleResult
from app.domain.models.scoring import ScanCoverage


class AggregationOutcome(DomainModel):
    """The single authoritative risk result for a report.

    ``finding_id_map`` maps every *pre-merge* finding id to the canonical
    finding id that survived aggregation, so AI advice and exports can keep
    referencing stable ids.
    """

    findings: tuple[Finding, ...] = ()
    rule_results: tuple[RuleResult, ...] = ()
    risk_summary: RiskSummary
    coverage: ScanCoverage
    finding_id_map: dict[UUID, UUID] = Field(default_factory=dict)
    deduplicated_count: int = Field(default=0, ge=0)
    aggregator_version: str = Field(default="1.0.0", max_length=32)

    @model_validator(mode="after")
    def _check_outcome(self) -> Self:
        fingerprints = [finding.fingerprint for finding in self.findings]
        if len(set(fingerprints)) != len(fingerprints):
            raise ValueError("aggregation outcome must not contain duplicate fingerprints")
        if self.risk_summary.total_findings != len(self.findings):
            raise ValueError("risk_summary.total_findings must equal len(findings)")
        return self


class ScoreInput(DomainModel):
    """Unified input for :class:`~app.domain.ports.ScoreEngine`.

    ``applicability`` must contain all four categories. A category is only
    ``False`` when the whole dimension genuinely does not apply — never because
    a single rule was not applicable or an engine failed.
    """

    findings: tuple[Finding, ...] = ()
    rule_results: tuple[RuleResult, ...] = ()
    coverage: ScanCoverage
    applicability: dict[RiskCategory, bool] = Field(
        default_factory=lambda: dict.fromkeys(RiskCategory, True)
    )

    @model_validator(mode="after")
    def _check_applicability(self) -> Self:
        if set(self.applicability) != set(RiskCategory):
            raise ValueError("applicability must contain every RiskCategory")
        return self

    @property
    def has_applicable_dimension(self) -> bool:
        return any(self.applicability.values())


__all__ = ["AggregationOutcome", "ScoreInput"]
