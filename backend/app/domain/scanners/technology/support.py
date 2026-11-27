"""Shared helpers for the BE-03 scanners (technology / completeness / platform).

This module owns:

* POSIX path arithmetic over ``FileInventory`` paths;
* bounded, coverage-accounted reads through the frozen ``FileReader`` port;
* construction of ``Evidence``, ``Finding``, ``RuleResult`` and ``Diagnostic``
  objects, including the canonical fingerprint call.

It performs no I/O of its own and imports nothing outside ``app.domain`` and the
standard library, so the domain layer stays free of infrastructure concerns.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Final

from app.domain.enums import (
    Confidence,
    CoverageStatus,  # noqa: F401  (re-exported for scanner modules)
    DiagnosticLevel,
    EngineStatus,
    FindingSource,
    RiskCategory,
    RuleStatus,
    Severity,
)
from app.domain.models.risk import Evidence, Finding
from app.domain.models.scanning import CoverageContribution, Diagnostic, RuleResult
from app.domain.ports.files import (
    FileDecodeError,
    FileNotEligibleError,
    FileNotFoundInSnapshotError,
    FileReader,
    FileTooLargeError,
)
from app.domain.rules.canonical import build_fingerprint, normalized_evidence_identity

#: Evidence snippets are optional; the model caps them at 500 characters.
MAX_SNIPPET: Final[int] = 480
#: Messages live in ``RuleResult``/``Diagnostic`` which cap at 1000 characters.
MAX_MESSAGE: Final[int] = 1000

#: Never analysed: VCS metadata, vendored trees and tool caches.
IGNORED_PATH_SEGMENTS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        ".mypy_cache",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "bower_components",
        "node_modules",
        "site-packages",
        "vendor",
        "venv",
    }
)

#: Directories that are build output, never a project root.
IGNORED_PROJECT_SEGMENTS: Final[frozenset[str]] = frozenset(
    {
        ".gradle",
        ".next",
        ".nuxt",
        "bin",
        "build",
        "coverage",
        "dist",
        "htmlcov",
        "obj",
        "out",
        "target",
    }
)

_SEVERITY_RANK: Final[dict[Severity, int]] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_CONFIDENCE_RANK: Final[dict[Confidence, int]] = {
    Confidence.HIGH: 2,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 0,
}


# ---------------------------------------------------------------------------
# Path arithmetic
# ---------------------------------------------------------------------------
def normalize_path(path: str) -> str:
    """Return a canonical repository-relative POSIX path."""
    value = (path or "").strip().replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.strip("/")


def parent_dir(path: str) -> str:
    value = normalize_path(path)
    return value.rsplit("/", 1)[0] if "/" in value else ""


def basename(path: str) -> str:
    return normalize_path(path).rsplit("/", 1)[-1]


def extension(path: str) -> str:
    """Lower-case extension including the dot (``""`` when there is none)."""
    name = basename(path).lower()
    index = name.rfind(".")
    return name[index:] if index > 0 else ""


def path_depth(path: str) -> int:
    value = normalize_path(path)
    return 0 if not value else value.count("/") + 1


def join_path(root: str, name: str) -> str:
    root_value = normalize_path(root)
    return f"{root_value}/{name}" if root_value else normalize_path(name)


def is_under(path: str, root: str) -> bool:
    """True when ``path`` is inside ``root`` (``""`` means the repository root)."""
    value = normalize_path(path)
    root_value = normalize_path(root)
    if not root_value:
        return True
    return value == root_value or value.startswith(f"{root_value}/")


def relative_to(path: str, root: str) -> str:
    value = normalize_path(path)
    root_value = normalize_path(root)
    if not root_value:
        return value
    return value[len(root_value) + 1 :] if value.startswith(f"{root_value}/") else value


def is_ignored_path(path: str) -> bool:
    segments = normalize_path(path).lower().split("/")
    return any(segment in IGNORED_PATH_SEGMENTS for segment in segments)


def is_ignored_project_root(path: str) -> bool:
    segments = normalize_path(path).lower().split("/")
    return any(segment in IGNORED_PROJECT_SEGMENTS for segment in segments)


def is_documentation_context(path: str) -> bool:
    """True for ``docs/``, ``examples/``-style paths (lower confidence only)."""
    segments = normalize_path(path).lower().split("/")[:-1]
    return any(
        segment in {"doc", "docs", "documentation", "example", "examples", "sample", "samples"}
        for segment in segments
    )


# ---------------------------------------------------------------------------
# Rule definitions
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RuleDefinition:
    """Frozen metadata for one rule id; findings inherit severity/confidence."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    remediation: str


# ---------------------------------------------------------------------------
# Evidence / finding construction
# ---------------------------------------------------------------------------
def make_evidence(
    path: str | None,
    *,
    line: int | None = None,
    snippet: str | None = None,
) -> Evidence:
    """Build redacted evidence, honouring the ``snippet requires line`` rule."""
    if path is None:
        # Missing-file findings use the contract's empty-evidence-path semantics.
        return Evidence()
    resolved_path = normalize_path(path)
    resolved_line = line if line is not None and line >= 1 else None
    resolved_snippet: str | None = None
    if snippet and resolved_line is not None:
        cleaned = " ".join(snippet.split())[:MAX_SNIPPET]
        resolved_snippet = cleaned or None
    return Evidence(
        file_path=resolved_path,
        start_line=resolved_line,
        end_line=resolved_line,
        snippet=resolved_snippet,
    )


def _finding_id(fingerprint: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"https://repolens.local/be03/finding/{fingerprint}")


def make_finding(
    *,
    definition: RuleDefinition,
    category: RiskCategory,
    description: str,
    evidence: Sequence[Evidence],
    anchor_path: str | None,
    identity_key: str | None = None,
    severity: Severity | None = None,
    confidence: Confidence | None = None,
    title: str | None = None,
    occurrence_count: int | None = None,
) -> Finding:
    """Build a Finding whose fingerprint comes from the canonical implementation.

    ``anchor_path`` is the file the finding is anchored to (or the *expected*
    path for missing-file findings); ``identity_key`` disambiguates several
    defects of the same rule on the same anchor (e.g. one per Windows command).
    """
    resolved_severity = severity or definition.severity
    resolved_confidence = confidence or definition.confidence
    identity = normalized_evidence_identity(
        normalized_snippet=identity_key or None,
        path=anchor_path,
    )
    fingerprint = build_fingerprint(
        category=category,
        rule_family=definition.rule_id,
        path=anchor_path,
        evidence_identity=identity,
    )
    resolved_evidence = tuple(evidence) if evidence else (Evidence(),)
    occurrences = occurrence_count or len(resolved_evidence)
    return Finding(
        id=_finding_id(fingerprint),
        rule_id=definition.rule_id,
        category=category,
        severity=resolved_severity,
        confidence=resolved_confidence,
        title=(title or definition.title)[:200],
        description=description[:4000],
        evidence=resolved_evidence,
        remediation=definition.remediation[:2000],
        fingerprint=fingerprint,
        occurrence_count=max(occurrences, len(resolved_evidence)),
        sources=(FindingSource.BUILTIN_RULE,),
    )


def highest_severity(findings: Sequence[Finding], fallback: Severity) -> Severity:
    if not findings:
        return fallback
    return max((finding.severity for finding in findings), key=lambda item: _SEVERITY_RANK[item])


def _highest_confidence(findings: Sequence[Finding], fallback: Confidence) -> Confidence:
    if not findings:
        return fallback
    return max(
        (finding.confidence for finding in findings), key=lambda item: _CONFIDENCE_RANK[item]
    )


# ---------------------------------------------------------------------------
# Rule results / diagnostics
# ---------------------------------------------------------------------------
def make_rule_result(
    definition: RuleDefinition,
    category: RiskCategory,
    status: RuleStatus,
    *,
    message: str,
    findings: Sequence[Finding] = (),
    duration_ms: float | None = None,
) -> RuleResult:
    """Build a rule result that satisfies the frozen status invariants."""
    if status is RuleStatus.FAIL:
        severity = highest_severity(findings, definition.severity)
        confidence = _highest_confidence(findings, definition.confidence)
        return RuleResult(
            rule_id=definition.rule_id,
            category=category,
            status=status,
            severity=severity,
            confidence=confidence,
            message=message[:MAX_MESSAGE],
            evidence_count=max(1, len(findings)),
            duration_ms=duration_ms,
        )
    return RuleResult(
        rule_id=definition.rule_id,
        category=category,
        status=status,
        message=message[:MAX_MESSAGE],
        evidence_count=0,
        duration_ms=duration_ms,
    )


def make_diagnostic(
    level: DiagnosticLevel,
    code: str,
    message: str,
    *,
    path: str | None = None,
) -> Diagnostic:
    resolved_path = normalize_path(path) if path else None
    return Diagnostic(
        level=level,
        code=code[:80],
        message=message[:MAX_MESSAGE],
        path=resolved_path or None,
    )


# ---------------------------------------------------------------------------
# Bounded, coverage-accounted reads
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ReadResult:
    path: str
    text: str | None
    reason: str | None = None
    detail: str | None = None

    @property
    def ok(self) -> bool:
        return self.text is not None


def _read_reason(error: Exception) -> str:
    if isinstance(error, FileTooLargeError):
        return "TOO_LARGE"
    if isinstance(error, FileDecodeError):
        return "DECODE_FAILED"
    if isinstance(error, FileNotEligibleError):
        return "EXCLUDED_PATTERN"
    if isinstance(error, FileNotFoundInSnapshotError):
        return "UNSUPPORTED"
    return "UNSUPPORTED"


class ReadSession:
    """Ordered reads with deterministic coverage accounting.

    ``planned`` is the set of files the scanner intends to inspect; anything the
    scanner could not read (or abandoned because of the deadline) is reported as
    ``files_unscanned`` with a reason from the frozen vocabulary.
    """

    __slots__ = (
        "_abandon_reason",
        "_details",
        "_failures",
        "_notes",
        "_planned",
        "_reader",
        "_scanned",
        "_texts",
    )

    def __init__(self, reader: FileReader, *, planned: Iterable[str] = ()) -> None:
        self._reader = reader
        self._planned: dict[str, None] = {}
        self._scanned: set[str] = set()
        self._failures: dict[str, str] = {}
        self._details: dict[str, str] = {}
        self._texts: dict[str, str] = {}
        self._notes: list[str] = []
        self._abandon_reason: str | None = None
        self.plan(planned)

    # -- planning ----------------------------------------------------------
    def plan(self, paths: Iterable[str]) -> None:
        for path in paths:
            key = normalize_path(path)
            if key:
                self._planned.setdefault(key, None)

    @property
    def planned_paths(self) -> tuple[str, ...]:
        return tuple(self._planned)

    def note(self, message: str) -> None:
        if message not in self._notes:
            self._notes.append(message)

    # -- reading -----------------------------------------------------------
    def read(self, path: str) -> ReadResult:
        key = normalize_path(path)
        self._planned.setdefault(key, None)
        if key in self._texts:
            return ReadResult(key, self._texts[key])
        if key in self._failures:
            return ReadResult(key, None, self._failures[key], self._details.get(key))
        try:
            text = self._reader.read_text(key)
        except Exception as error:
            reason = _read_reason(error)
            detail = f"{type(error).__name__}: {error}"[:200]
            self._failures[key] = reason
            self._details[key] = detail
            return ReadResult(key, None, reason, detail)
        self._scanned.add(key)
        self._texts[key] = text
        return ReadResult(key, text)

    def as_reader(self) -> FileReader:
        """Expose the session as a ``FileReader`` (shared reads and coverage)."""
        return _SessionReader(self)

    def skip(self, path: str, reason: str, detail: str | None = None) -> None:
        key = normalize_path(path)
        self._planned.setdefault(key, None)
        if key in self._scanned:
            return
        self._failures[key] = reason
        if detail:
            self._details[key] = detail[:200]

    def abandon_remaining(self, reason: str) -> None:
        """Mark every planned-but-unread file with ``reason``."""
        self._abandon_reason = reason
        for path in self._planned:
            if path not in self._scanned and path not in self._failures:
                self._failures[path] = reason

    # -- reporting ---------------------------------------------------------
    @property
    def unscanned_count(self) -> int:
        return sum(1 for path in self._planned if path not in self._scanned)

    def coverage(
        self,
        *,
        excluded_files: int = 0,
        engine_status: EngineStatus = EngineStatus.OK,
    ) -> CoverageContribution:
        considered = len(self._planned)
        scanned = sum(1 for path in self._planned if path in self._scanned)
        unscanned = considered - scanned
        reasons: Counter[str] = Counter(
            self._failures[path] for path in self._planned if path in self._failures
        )
        missing = unscanned - sum(reasons.values())
        if missing > 0:
            reasons[self._abandon_reason or "EXCLUDED_PATTERN"] += missing
        status = engine_status
        if unscanned and status is EngineStatus.OK:
            status = EngineStatus.DEGRADED
        return CoverageContribution(
            files_considered=considered,
            files_scanned=scanned,
            files_excluded=max(0, excluded_files),
            files_unscanned=unscanned,
            skipped_reasons=dict(sorted(reasons.items())),
            limitations=tuple(self._notes),
            engine_statuses={"builtin": status},
        )


class _SessionReader:
    """``FileReader`` adapter that routes every read through a ``ReadSession``."""

    __slots__ = ("_session",)

    def __init__(self, session: ReadSession) -> None:
        self._session = session

    def read_text(self, path: str) -> str:
        result = self._session.read(path)
        if result.text is None:
            raise FileNotFoundInSnapshotError(path) from None
        return result.text


def excluded_entry_count(files: Iterable[object]) -> int:
    """Count inventory entries that are not eligible for text analysis."""
    return sum(1 for entry in files if not getattr(entry, "eligible", True))


@dataclass(slots=True)
class RuleOutcome:
    """Accumulator for one rule evaluation."""

    definition: RuleDefinition
    status: RuleStatus
    message: str
    findings: list[Finding] = field(default_factory=list)

    def result(self, category: RiskCategory, duration_ms: float | None = None) -> RuleResult:
        return make_rule_result(
            self.definition,
            category,
            self.status,
            message=self.message,
            findings=self.findings,
            duration_ms=duration_ms,
        )


__all__ = [
    "IGNORED_PATH_SEGMENTS",
    "IGNORED_PROJECT_SEGMENTS",
    "MAX_MESSAGE",
    "MAX_SNIPPET",
    "ReadResult",
    "ReadSession",
    "RuleDefinition",
    "RuleOutcome",
    "basename",
    "excluded_entry_count",
    "extension",
    "highest_severity",
    "is_documentation_context",
    "is_ignored_path",
    "is_ignored_project_root",
    "is_under",
    "join_path",
    "make_diagnostic",
    "make_evidence",
    "make_finding",
    "make_rule_result",
    "normalize_path",
    "parent_dir",
    "path_depth",
    "relative_to",
]
