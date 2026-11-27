"""Report aggregate, summary and cache key."""

from __future__ import annotations

import hashlib
from typing import Self
from uuid import UUID

from pydantic import Field, model_validator

from app.domain.enums import (
    AIStatus,
    CoverageStatus,
    ReadinessLevel,
    RepositoryProviderName,
)
from app.domain.models.common import (
    CommitSha,
    DomainModel,
    Sha256Hex,
    UtcDateTime,
    VersionString,
)
from app.domain.models.risk import Finding, RiskSummary
from app.domain.models.scanning import RuleResult
from app.domain.models.scoring import ReadinessScore, ScanCoverage
from app.domain.models.technology import DetectedProject, Technology


class ReportCacheKey(DomainModel):
    """Immutable cache identity for a complete report.

    This is a *lookup* key, never a uniqueness constraint on stored reports:
    ``force_rescan`` legitimately produces several reports for the same key.
    """

    provider: RepositoryProviderName
    provider_repository_id: int = Field(gt=0)
    commit_sha: CommitSha
    engine_version: VersionString
    rule_version: VersionString
    scoring_version: VersionString
    scan_policy_version: VersionString
    scan_config_hash: Sha256Hex

    def to_string(self) -> str:
        return "|".join(
            (
                self.provider.value,
                str(self.provider_repository_id),
                self.commit_sha,
                self.engine_version,
                self.rule_version,
                self.scoring_version,
                self.scan_policy_version,
                self.scan_config_hash,
            )
        )

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.to_string().encode("utf-8")).hexdigest()


class Report(DomainModel):
    """A complete, immutable health-check report."""

    id: UUID
    repository_id: UUID
    task_id: UUID
    provider: RepositoryProviderName
    provider_repository_id: int = Field(gt=0)
    commit_sha: CommitSha
    branch: str | None = Field(default=None, max_length=255)
    schema_version: VersionString
    engine_version: VersionString
    rule_version: VersionString
    scoring_version: VersionString
    scan_policy_version: VersionString
    scan_config_hash: Sha256Hex
    technologies: tuple[Technology, ...] = ()
    projects: tuple[DetectedProject, ...] = ()
    coverage: ScanCoverage
    score: ReadinessScore
    risk_summary: RiskSummary
    rule_results: tuple[RuleResult, ...] = ()
    findings: tuple[Finding, ...] = ()
    ai_status: AIStatus = AIStatus.NOT_REQUESTED
    created_at: UtcDateTime

    @model_validator(mode="after")
    def _check_report(self) -> Self:
        fingerprints = [finding.fingerprint for finding in self.findings]
        if len(set(fingerprints)) != len(fingerprints):
            raise ValueError("report findings must have unique fingerprints")
        if self.risk_summary.total_findings != len(self.findings):
            raise ValueError("risk_summary.total_findings must equal len(findings)")
        rule_ids = [result.rule_id for result in self.rule_results]
        if len(set(rule_ids)) != len(rule_ids):
            raise ValueError("rule_results must be unique per rule_id")
        if self.coverage.status is not CoverageStatus.COMPLETE and not self.score.provisional:
            raise ValueError("incomplete coverage must never produce a final score")
        return self

    @property
    def is_cacheable(self) -> bool:
        return (
            self.coverage.status is CoverageStatus.COMPLETE
            and not self.score.provisional
            and self.score.final_score is not None
        )

    def cache_key(self) -> ReportCacheKey:
        return ReportCacheKey(
            provider=self.provider,
            provider_repository_id=self.provider_repository_id,
            commit_sha=self.commit_sha,
            engine_version=self.engine_version,
            rule_version=self.rule_version,
            scoring_version=self.scoring_version,
            scan_policy_version=self.scan_policy_version,
            scan_config_hash=self.scan_config_hash,
        )


class ReportSummary(DomainModel):
    """Lightweight report projection for list endpoints."""

    id: UUID
    repository_id: UUID
    commit_sha: CommitSha
    branch: str | None = Field(default=None, max_length=255)
    final_score: int | None = None
    readiness_level: ReadinessLevel
    coverage_status: CoverageStatus
    findings_total: int = Field(default=0, ge=0)
    critical_count: int = Field(default=0, ge=0)
    high_count: int = Field(default=0, ge=0)
    ai_status: AIStatus = AIStatus.NOT_REQUESTED
    cache_hit: bool = False
    created_at: UtcDateTime

    @model_validator(mode="after")
    def _check_summary(self) -> Self:
        if self.critical_count + self.high_count > self.findings_total:
            raise ValueError("critical_count + high_count cannot exceed findings_total")
        if self.coverage_status is not CoverageStatus.COMPLETE:
            if self.final_score is not None:
                raise ValueError("incomplete coverage summaries must not expose a score")
            if self.readiness_level is not ReadinessLevel.UNKNOWN:
                raise ValueError("incomplete coverage summaries are UNKNOWN")
        return self


__all__ = ["Report", "ReportCacheKey", "ReportSummary"]
