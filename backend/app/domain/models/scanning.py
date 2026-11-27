"""Scan policy, runtime context, rule results and scanner results."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Self
from uuid import UUID

from pydantic import Field, model_validator

from app.domain.enums import (
    Confidence,
    DiagnosticLevel,
    EngineStatus,
    RiskCategory,
    RuleStatus,
    ScannerStatus,
    Severity,
)
from app.domain.models.common import DomainModel, PosixRelativePath
from app.domain.models.repository import CommitInfo, RepositoryMetadata, RepositoryRef
from app.domain.models.risk import Finding
from app.domain.models.snapshot import FileInventory, RepositorySnapshot
from app.domain.models.technology import TechnologyProfile

if TYPE_CHECKING:  # pragma: no cover - import cycle guard
    from app.domain.ports.files import FileReader

RuleParameterValue = str | int | float | bool | None


class RuleConfig(DomainModel):
    """Rule selection/parameterisation. Cannot be supplied by the scanned repo."""

    ruleset_version: str = Field(min_length=1, max_length=32)
    enabled_rules: tuple[str, ...] | None = None
    disabled_rules: tuple[str, ...] = ()
    parameters: dict[str, RuleParameterValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_selection(self) -> Self:
        if self.enabled_rules is not None and self.disabled_rules:
            raise ValueError("use either enabled_rules or disabled_rules, not both")
        if self.enabled_rules is not None and len(set(self.enabled_rules)) != len(
            self.enabled_rules
        ):
            raise ValueError("enabled_rules must not contain duplicates")
        return self


class ScanPolicy(DomainModel):
    """Immutable snapshot of the operational limits used for one scan."""

    version: str = Field(min_length=1, max_length=32)
    max_archive_bytes: int = Field(gt=0)
    max_extracted_bytes: int = Field(gt=0)
    max_files: int = Field(gt=0)
    max_file_bytes: int = Field(gt=0)
    max_text_bytes: int = Field(gt=0)
    timeout_seconds: int = Field(gt=0)
    max_concurrent: int = Field(ge=1, le=8)
    max_queued: int = Field(ge=1, le=200)
    excluded_patterns: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _check_policy(self) -> Self:
        if self.max_extracted_bytes < self.max_archive_bytes:
            raise ValueError("max_extracted_bytes must be >= max_archive_bytes")
        if self.max_text_bytes > self.max_file_bytes:
            raise ValueError("max_text_bytes must be <= max_file_bytes")
        return self


class CancellationToken:
    """Cooperative cancellation signal shared with worker threads.

    Threads cannot be force-killed; scanners must poll :meth:`raise_if_cancelled`
    at safe points. Work that cannot cooperate must run in a killable process.
    """

    __slots__ = ("_event", "_reason")

    def __init__(self) -> None:
        self._event = threading.Event()
        self._reason: str | None = None

    def cancel(self, reason: str = "cancelled") -> None:
        if not self._event.is_set():
            self._reason = reason
        self._event.set()

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        return self._reason

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise ScanCancelledError(self._reason or "cancelled")

    def wait(self, timeout: float) -> bool:
        return self._event.wait(timeout)


class ScanCancelledError(Exception):
    """Raised by cooperative components when a scan is cancelled."""


@dataclass(frozen=True, slots=True)
class ScanContext:
    """Everything a scanner needs, and nothing more.

    Runtime-only: contains a :class:`FileReader` and a cancellation token, so it
    is never persisted or serialised.
    """

    task_id: UUID
    repository: RepositoryRef
    metadata: RepositoryMetadata
    commit: CommitInfo
    snapshot: RepositorySnapshot
    inventory: FileInventory
    reader: FileReader
    technology: TechnologyProfile
    policy: ScanPolicy
    rule_config: RuleConfig
    scanner_config_hash: str
    deadline_monotonic: float
    cancellation: CancellationToken = field(default_factory=CancellationToken)

    def remaining_seconds(self) -> float:
        return self.deadline_monotonic - time.monotonic()

    def deadline_exceeded(self) -> bool:
        return self.remaining_seconds() <= 0

    def check_budget(self) -> None:
        """Raise when the scan must stop (deadline or cancellation)."""
        self.cancellation.raise_if_cancelled()
        if self.deadline_exceeded():
            raise ScanDeadlineExceededError(f"scan deadline exceeded for task {self.task_id}")


class ScanDeadlineExceededError(Exception):
    """Raised when a scanner exceeds the configured scan deadline."""


class Diagnostic(DomainModel):
    level: DiagnosticLevel = DiagnosticLevel.INFO
    code: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=1000)
    path: PosixRelativePath | None = None


class RuleResult(DomainModel):
    """Outcome of one rule, including rules that passed or did not apply.

    ``NOT_APPLICABLE`` and ``NOT_EVALUATED`` are distinct and both matter for
    coverage accounting.
    """

    rule_id: str = Field(min_length=1, max_length=120)
    category: RiskCategory
    status: RuleStatus
    severity: Severity | None = None
    confidence: Confidence | None = None
    message: str = Field(default="", max_length=1000)
    evidence_count: int = Field(default=0, ge=0)
    duration_ms: float | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _check_status(self) -> Self:
        if self.status is RuleStatus.FAIL:
            if self.severity is None or self.confidence is None:
                raise ValueError("FAIL results require severity and confidence")
            if self.evidence_count < 1:
                raise ValueError("FAIL results require at least one evidence item")
        else:
            if self.severity is not None or self.confidence is not None:
                raise ValueError("non-FAIL results must not carry severity or confidence")
        if self.status is RuleStatus.NOT_EVALUATED and self.evidence_count:
            raise ValueError("NOT_EVALUATED results cannot report evidence")
        return self


class CoverageContribution(DomainModel):
    """What one scanner actually examined."""

    files_considered: int = Field(default=0, ge=0)
    files_scanned: int = Field(default=0, ge=0)
    files_excluded: int = Field(default=0, ge=0)
    files_unscanned: int = Field(default=0, ge=0)
    skipped_reasons: dict[str, int] = Field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    engine_statuses: dict[str, EngineStatus] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_contribution(self) -> Self:
        if self.files_considered != self.files_scanned + self.files_unscanned:
            raise ValueError("files_considered must equal files_scanned + files_unscanned")
        if any(count < 0 for count in self.skipped_reasons.values()):
            raise ValueError("skipped_reasons counts must be non-negative")
        return self


class ScannerResult(DomainModel):
    scanner_id: str = Field(min_length=1, max_length=60)
    scanner_version: str = Field(min_length=1, max_length=32)
    category: RiskCategory
    status: ScannerStatus
    findings: tuple[Finding, ...] = ()
    rule_results: tuple[RuleResult, ...] = ()
    coverage: CoverageContribution = Field(default_factory=CoverageContribution)
    diagnostics: tuple[Diagnostic, ...] = ()
    duration_ms: float = Field(default=0.0, ge=0)

    @model_validator(mode="after")
    def _check_scanner_result(self) -> Self:
        for finding in self.findings:
            if finding.category is not self.category:
                raise ValueError(
                    f"finding {finding.rule_id} category {finding.category.value} "
                    f"does not match scanner category {self.category.value}"
                )
        for result in self.rule_results:
            if result.category is not self.category:
                raise ValueError(
                    f"rule {result.rule_id} category {result.category.value} "
                    f"does not match scanner category {self.category.value}"
                )
        if self.status is ScannerStatus.skipped and self.findings:
            raise ValueError("skipped scanners cannot produce findings")
        if self.status is ScannerStatus.failed and self.findings:
            raise ValueError("failed scanners cannot produce findings (use partial)")
        return self

    @property
    def is_usable(self) -> bool:
        return self.status in {ScannerStatus.success, ScannerStatus.partial}


def compute_scan_config_hash(policy: ScanPolicy, rule_config: RuleConfig) -> str:
    """Deterministic hash of everything that can change scan output.

    Participates in the report cache key so that configuration changes never
    reuse stale reports.
    """
    payload = {
        "policy": {
            "version": policy.version,
            "max_archive_bytes": policy.max_archive_bytes,
            "max_extracted_bytes": policy.max_extracted_bytes,
            "max_files": policy.max_files,
            "max_file_bytes": policy.max_file_bytes,
            "max_text_bytes": policy.max_text_bytes,
            "timeout_seconds": policy.timeout_seconds,
            "excluded_patterns": list(policy.excluded_patterns),
        },
        "rules": {
            "ruleset_version": rule_config.ruleset_version,
            "enabled_rules": list(rule_config.enabled_rules) if rule_config.enabled_rules else None,
            "disabled_rules": list(rule_config.disabled_rules),
            "parameters": {
                key: rule_config.parameters[key] for key in sorted(rule_config.parameters)
            },
        },
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = [
    "CancellationToken",
    "CoverageContribution",
    "Diagnostic",
    "RuleConfig",
    "RuleParameterValue",
    "RuleResult",
    "ScanCancelledError",
    "ScanContext",
    "ScanDeadlineExceededError",
    "ScanPolicy",
    "ScannerResult",
    "compute_scan_config_hash",
]
