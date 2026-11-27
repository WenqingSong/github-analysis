"""Frozen public enums for RepoLens.

The first block (``RiskCategory`` … ``AIMode``) is part of the frozen baseline.
Adding members is a contract change and must be requested through BE-01/BE-09.
Values are serialised verbatim over the API; do not rename them.
"""

from __future__ import annotations

from enum import StrEnum


# ---------------------------------------------------------------------------
# Frozen baseline enums
# ---------------------------------------------------------------------------
class RiskCategory(StrEnum):
    """The four analysis dimensions. Names must not be aliased."""

    COMPLETENESS = "COMPLETENESS"
    PLATFORM = "PLATFORM"
    PORTABILITY = "PORTABILITY"
    SECURITY = "SECURITY"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RuleStatus(StrEnum):
    """Rule evaluation outcome.

    ``NOT_APPLICABLE`` (rule does not apply to this repository) and
    ``NOT_EVALUATED`` (rule could not be evaluated) are never interchangeable.
    """

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_EVALUATED = "NOT_EVALUATED"


class ScannerStatus(StrEnum):
    success = "success"
    partial = "partial"
    failed = "failed"
    skipped = "skipped"


class ScanStatus(StrEnum):
    """Task lifecycle. No other task status values are permitted."""

    QUEUED = "QUEUED"
    FETCHING = "FETCHING"
    INDEXING = "INDEXING"
    SCANNING = "SCANNING"
    SCORING = "SCORING"
    GENERATING_REPORT = "GENERATING_REPORT"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ReadinessLevel(StrEnum):
    READY = "READY"
    MOSTLY_READY = "MOSTLY_READY"
    NEEDS_REMEDIATION = "NEEDS_REMEDIATION"
    NOT_READY = "NOT_READY"
    UNKNOWN = "UNKNOWN"


class CoverageStatus(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class AIStatus(StrEnum):
    NOT_CONFIGURED = "NOT_CONFIGURED"
    NOT_REQUESTED = "NOT_REQUESTED"
    GENERATING = "GENERATING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AIMode(StrEnum):
    disabled = "disabled"
    mock = "mock"
    real = "real"


# ---------------------------------------------------------------------------
# Supporting enums (owned by BE-01, required by multiple modules)
# ---------------------------------------------------------------------------
class RepositoryProviderName(StrEnum):
    GITHUB = "github"


class TechnologyKind(StrEnum):
    LANGUAGE = "LANGUAGE"
    FRAMEWORK = "FRAMEWORK"
    RUNTIME = "RUNTIME"
    PACKAGE_MANAGER = "PACKAGE_MANAGER"
    BUILD_TOOL = "BUILD_TOOL"
    DATABASE = "DATABASE"
    CONTAINER = "CONTAINER"
    OTHER = "OTHER"


class Ecosystem(StrEnum):
    PYTHON = "PYTHON"
    NODE = "NODE"
    GO = "GO"
    JAVA = "JAVA"
    RUST = "RUST"
    PHP = "PHP"
    RUBY = "RUBY"
    DOTNET = "DOTNET"
    OTHER = "OTHER"


class ManifestKind(StrEnum):
    REQUIREMENTS = "REQUIREMENTS"
    PYPROJECT = "PYPROJECT"
    SETUP_PY = "SETUP_PY"
    PIPFILE = "PIPFILE"
    PACKAGE_JSON = "PACKAGE_JSON"
    GO_MOD = "GO_MOD"
    POM = "POM"
    GRADLE = "GRADLE"
    CARGO = "CARGO"
    COMPOSER = "COMPOSER"
    GEMFILE = "GEMFILE"
    CSPROJ = "CSPROJ"
    SOLUTION = "SOLUTION"
    DOCKERFILE = "DOCKERFILE"
    COMPOSE = "COMPOSE"
    OTHER = "OTHER"


class ProjectKind(StrEnum):
    APPLICATION = "APPLICATION"
    LIBRARY = "LIBRARY"
    SERVICE = "SERVICE"
    MONOREPO = "MONOREPO"
    DOCUMENTATION = "DOCUMENTATION"
    UNKNOWN = "UNKNOWN"


class ExcludedReason(StrEnum):
    """Why a file is excluded from analysis (``FileEntry.eligible is False``)."""

    BINARY = "BINARY"
    EXCLUDED_PATTERN = "EXCLUDED_PATTERN"
    TOO_LARGE = "TOO_LARGE"
    SYMLINK = "SYMLINK"
    UNSAFE_PATH = "UNSAFE_PATH"
    DUPLICATE = "DUPLICATE"
    UNSUPPORTED = "UNSUPPORTED"


class EngineStatus(StrEnum):
    """Health of an analysis engine (e.g. gitleaks, custom regex engine)."""

    OK = "OK"
    DEGRADED = "DEGRADED"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    SKIPPED = "SKIPPED"


class FindingSource(StrEnum):
    """Which engine produced (or corroborated) a finding."""

    GITLEAKS = "GITLEAKS"
    CUSTOM_RULE = "CUSTOM_RULE"
    BUILTIN_RULE = "BUILTIN_RULE"
    HEURISTIC = "HEURISTIC"


class DiagnosticLevel(StrEnum):
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class ScanEventType(StrEnum):
    """SSE event names."""

    STARTED = "scan.started"
    PROGRESS = "scan.progress"
    COMPLETED = "scan.completed"
    PARTIAL = "scan.partial"
    FAILED = "scan.failed"
    CANCELLED = "scan.cancelled"
    HEARTBEAT = "heartbeat"


class ExportFormat(StrEnum):
    json = "json"
    markdown = "markdown"


#: Task statuses that terminate a scan.
TERMINAL_SCAN_STATUSES: frozenset[ScanStatus] = frozenset(
    {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.CANCELLED}
)

#: Statuses that mean "the task occupies a queue slot".
ACTIVE_SCAN_STATUSES: frozenset[ScanStatus] = frozenset(
    status for status in ScanStatus if status not in TERMINAL_SCAN_STATUSES
)

__all__ = [
    "ACTIVE_SCAN_STATUSES",
    "TERMINAL_SCAN_STATUSES",
    "AIMode",
    "AIStatus",
    "Confidence",
    "CoverageStatus",
    "DiagnosticLevel",
    "Ecosystem",
    "EngineStatus",
    "ExcludedReason",
    "ExportFormat",
    "FindingSource",
    "ManifestKind",
    "ProjectKind",
    "ReadinessLevel",
    "RepositoryProviderName",
    "RiskCategory",
    "RuleStatus",
    "ScanEventType",
    "ScanStatus",
    "ScannerStatus",
    "Severity",
    "TechnologyKind",
]
