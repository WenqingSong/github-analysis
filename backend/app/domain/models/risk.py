"""Risk findings, evidence and summaries."""

from __future__ import annotations

from typing import Annotated, Self
from uuid import UUID

from pydantic import Field, StringConstraints, field_validator, model_validator

from app.domain.enums import Confidence, FindingSource, RiskCategory, Severity
from app.domain.models.common import (
    DomainModel,
    EvidenceHash,
    FingerprintHex,
    HttpsUrl,
    PosixRelativePath,
)

RuleId = Annotated[
    str,
    StringConstraints(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"),
]


class Evidence(DomainModel):
    """Redacted proof of a finding.

    ``redacted`` is always ``True``: raw secrets/tokens must never reach a
    domain object, a log line, the database or an AI prompt.
    """

    file_path: PosixRelativePath | None = None
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    snippet: str | None = Field(default=None, max_length=500)
    redacted: bool = True
    source_url: HttpsUrl | None = None
    evidence_hash: EvidenceHash | None = None

    @field_validator("redacted")
    @classmethod
    def _must_be_redacted(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("evidence must be redacted before entering the domain")
        return value

    @model_validator(mode="after")
    def _check_ranges(self) -> Self:
        if self.start_line is None and self.end_line is not None:
            raise ValueError("end_line requires start_line")
        if (
            self.start_line is not None
            and self.end_line is not None
            and self.end_line < self.start_line
        ):
            raise ValueError("end_line must be >= start_line")
        if self.snippet is not None and self.start_line is None:
            raise ValueError("snippet requires start_line")
        return self


class Finding(DomainModel):
    """A single risk item.

    ``id`` is the entity identity, ``fingerprint`` is the stable semantic
    identity used for de-duplication across engines and scans.
    """

    id: UUID
    rule_id: RuleId
    category: RiskCategory
    severity: Severity
    confidence: Confidence
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    evidence: tuple[Evidence, ...] = Field(min_length=1)
    remediation: str | None = Field(default=None, max_length=2000)
    fingerprint: FingerprintHex
    occurrence_count: int = Field(default=1, ge=1)
    sources: tuple[FindingSource, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_occurrences(self) -> Self:
        if self.occurrence_count < len(self.evidence):
            raise ValueError("occurrence_count cannot be lower than the number of evidence items")
        if len(set(self.sources)) != len(self.sources):
            raise ValueError("sources must not contain duplicates")
        return self


class RiskSummary(DomainModel):
    """Deterministic statistics over the deduplicated finding set."""

    total_findings: int = Field(default=0, ge=0)
    by_severity: dict[Severity, int] = Field(default_factory=lambda: dict.fromkeys(Severity, 0))
    by_category: dict[RiskCategory, int] = Field(
        default_factory=lambda: dict.fromkeys(RiskCategory, 0)
    )
    highest_severity: Severity | None = None
    critical_high_confidence_count: int = Field(default=0, ge=0)
    deduplicated_count: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _check_totals(self) -> Self:
        if set(self.by_severity) != set(Severity):
            raise ValueError("by_severity must contain every Severity value")
        if set(self.by_category) != set(RiskCategory):
            raise ValueError("by_category must contain every RiskCategory value")
        if any(value < 0 for value in self.by_severity.values()):
            raise ValueError("by_severity counts must be non-negative")
        if any(value < 0 for value in self.by_category.values()):
            raise ValueError("by_category counts must be non-negative")
        if sum(self.by_severity.values()) != self.total_findings:
            raise ValueError("by_severity must sum to total_findings")
        if sum(self.by_category.values()) != self.total_findings:
            raise ValueError("by_category must sum to total_findings")
        if self.critical_high_confidence_count > self.by_severity[Severity.CRITICAL]:
            raise ValueError("critical_high_confidence_count cannot exceed CRITICAL findings")
        if self.total_findings == 0:
            if self.highest_severity is not None:
                raise ValueError("empty summaries cannot declare highest_severity")
        else:
            expected = next(s for s in Severity if self.by_severity[s] > 0)
            if self.highest_severity is not expected:
                raise ValueError(f"highest_severity must be {expected.value}")
        return self


class SecretMatch(DomainModel):
    """Engine-level secret hit. Never carries the raw secret."""

    engine_id: str = Field(min_length=1, max_length=60)
    rule_id: RuleId
    path: PosixRelativePath
    line: int = Field(ge=1)
    secret_hash: EvidenceHash
    snippet: str = Field(max_length=500)
    entropy: float | None = Field(default=None, ge=0)


class SecretScanResult(DomainModel):
    """Result of a :class:`~app.domain.ports.SecretEngine` invocation."""

    engine_id: str = Field(min_length=1, max_length=60)
    available: bool
    matches: tuple[SecretMatch, ...] = ()
    error: str | None = Field(default=None, max_length=1000)
    duration_ms: float = Field(default=0.0, ge=0)

    @model_validator(mode="after")
    def _check_availability(self) -> Self:
        if not self.available and self.error is None:
            raise ValueError("unavailable engines must report an error")
        if not self.available and self.matches:
            raise ValueError("unavailable engines cannot return matches")
        return self


__all__ = ["Evidence", "Finding", "RiskSummary", "RuleId", "SecretMatch", "SecretScanResult"]
