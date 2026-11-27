"""Portability scanner: hardcoded environment bound absolute paths.

The scanner never reads the filesystem directly: it consumes the frozen
``ScanContext`` (inventory + ``FileReader``) and returns a ``ScannerResult``.

False positive controls (each one is covered by a test):

* documentation (``*.md``, ``*.rst``, ``docs/**``) is not a portability risk -
  examples of other people's paths are legitimate documentation;
* POSIX absolute paths inside a ``Dockerfile`` are image internal, so only
  Windows and UNC roots are reported there;
* comment-only occurrences are ignored;
* tokens containing glob/regex metacharacters are rejected upstream;
* URL paths, relative paths and system conventions never match a root pattern.
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from app.domain.enums import (
    Confidence,
    DiagnosticLevel,
    EngineStatus,
    FindingSource,
    RiskCategory,
    RuleStatus,
    ScannerStatus,
    Severity,
)
from app.domain.models.risk import Evidence, Finding
from app.domain.models.scanning import (
    CoverageContribution,
    Diagnostic,
    RuleResult,
    ScanCancelledError,
    ScanContext,
    ScanDeadlineExceededError,
    ScannerResult,
)
from app.domain.ports.files import (
    FileDecodeError,
    FileNotEligibleError,
    FileReadError,
    FileTooLargeError,
)
from app.domain.ports.support import Redactor
from app.domain.rules.canonical import build_fingerprint, normalized_evidence_identity
from app.domain.scanners.portability.patterns import ALL_RULES, RULES, PathHit, iter_path_hits

SCANNER_ID = "portability"
SCANNER_VERSION = "1.0.0"

#: Evidence list is capped so a pathological file cannot explode a finding.
MAX_EVIDENCE_PER_FINDING = 20
#: Hard caps keep one hostile file from dominating the scan budget.
MAX_HITS_PER_FILE = 50
MAX_HITS_PER_SCAN = 500
MAX_LINE_LENGTH = 4000
SNIPPET_LENGTH = 300

_NAMESPACE = uuid.UUID("6f0f5c62-5c33-4c1f-9a7e-0f0f4f5b6a11")

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class FileKind:
    """Coarse file classes used for context decisions."""

    DOCUMENTATION = "documentation"
    EXAMPLE = "example"
    TEST = "test"
    DOCKERFILE = "dockerfile"
    SOURCE = "source"


_DOC_EXTENSIONS = frozenset({".md", ".markdown", ".mdx", ".rst", ".adoc", ".asciidoc", ".org"})
_DOC_PREFIXES = ("docs/", "doc/", "documentation/", "website/", "site/", "blog/")
_DOC_NAMES = re.compile(
    r"^(readme|license|licence|changelog|changes|contributing|authors|notice|security|"
    r"code_of_conduct|support|faq)(\.[a-z0-9]+)?$",
    re.IGNORECASE,
)
_EXAMPLE_PREFIXES = ("examples/", "example/", "samples/", "sample/", "demo/", "demos/")
_TEST_PREFIXES = ("tests/", "test/", "spec/", "specs/", "__tests__/", "testing/")
_TEST_NAMES = re.compile(r"(^test_.*|.*_test\.[a-z0-9]+|.*\.(test|spec)\.[a-z0-9]+)$")
_DOCKERFILE_NAMES = frozenset({"dockerfile", "containerfile"})

#: POSIX roots that describe the *image* rather than the developer machine.
_CONTAINER_IMAGE_RULES = frozenset({"PTH-002", "PTH-003", "PTH-005"})


def classify_path(path: str) -> str:
    """Classify a repository relative POSIX path for context decisions."""
    lowered = path.lower()
    name = PurePosixPath(lowered).name
    if name in _DOCKERFILE_NAMES or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return FileKind.DOCKERFILE
    suffix = PurePosixPath(lowered).suffix
    if suffix in _DOC_EXTENSIONS or lowered.startswith(_DOC_PREFIXES) or _DOC_NAMES.match(name):
        return FileKind.DOCUMENTATION
    if lowered.startswith(_EXAMPLE_PREFIXES):
        return FileKind.EXAMPLE
    if lowered.startswith(_TEST_PREFIXES) or _TEST_NAMES.match(name):
        return FileKind.TEST
    return FileKind.SOURCE


_QUOTE_CHARS = "\"'`"


def code_prefix_end(line: str) -> int:
    """Index where a trailing comment starts (``len(line)`` when there is none)."""
    quote: str | None = None
    index = 0
    length = len(line)
    stripped_start = length - len(line.lstrip())
    while index < length:
        char = line[index]
        if quote is not None:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if char in _QUOTE_CHARS:
            quote = char
            index += 1
            continue
        if char == "#":
            return index
        if char == "/" and line[index : index + 2] == "//":
            return index
        if char == "-" and line[index : index + 2] == "--":
            return index
        if char == ";" and index == stripped_start:
            return index
        index += 1
    return length


@dataclass(slots=True)
class _Aggregate:
    """Occurrences of one semantic path risk, before turning into a Finding."""

    rule_id: str
    identity: str
    severity: Severity
    confidence: Confidence
    detail: str
    occurrences: int = 0
    evidence: list[Evidence] = field(default_factory=list)

    def add(self, path: str, line: int, snippet: str, severity: Severity) -> None:
        self.occurrences += 1
        if _SEVERITY_ORDER[severity] < _SEVERITY_ORDER[self.severity]:
            self.severity = severity
        if len(self.evidence) >= MAX_EVIDENCE_PER_FINDING:
            return
        self.evidence.append(
            Evidence(file_path=path, start_line=line, end_line=line, snippet=snippet)
        )


class PortabilityScanner:
    """``Scanner`` implementation for the PORTABILITY category."""

    scanner_id = SCANNER_ID
    category = RiskCategory.PORTABILITY
    version = SCANNER_VERSION

    def __init__(self, redactor: Redactor) -> None:
        self._redactor = redactor

    # -- public API --------------------------------------------------------
    def scan(self, context: ScanContext) -> ScannerResult:
        started = time.perf_counter()
        aggregates: dict[tuple[str, str], _Aggregate] = {}
        diagnostics: list[Diagnostic] = []
        skipped: dict[str, int] = {}

        entries = [
            entry
            for entry in context.inventory.files
            if entry.eligible and entry.is_text and not entry.has_read_error
        ]
        excluded = sum(
            1 for entry in context.inventory.files if not (entry.eligible and entry.is_text)
        )
        document_only = all(
            classify_path(entry.path) == FileKind.DOCUMENTATION for entry in entries
        )

        scanned = 0
        total_hits = 0
        stop_reason: str | None = None

        try:
            for entry in entries:
                context.check_budget()
                if stop_reason is not None:
                    break
                try:
                    text = context.reader.read_text(entry.path)
                except FileReadError as error:
                    reason = _skip_reason(error)
                    skipped[reason] = skipped.get(reason, 0) + 1
                    continue
                kind = classify_path(entry.path)
                file_hits = 0
                if kind != FileKind.DOCUMENTATION:
                    file_hits = self._scan_text(
                        text=text,
                        path=entry.path,
                        kind=kind,
                        aggregates=aggregates,
                        diagnostics=diagnostics,
                    )
                total_hits += file_hits
                scanned += 1
                if total_hits >= MAX_HITS_PER_SCAN:
                    stop_reason = "hit limit reached"
                elif file_hits >= MAX_HITS_PER_FILE:
                    stop_reason = "per-file hit limit reached"
        except (ScanDeadlineExceededError, ScanCancelledError) as error:
            stop_reason = f"scan stopped early: {type(error).__name__}"
            not_attempted = max(0, len(entries) - scanned)
            skipped["DEADLINE_EXCEEDED"] = skipped.get("DEADLINE_EXCEEDED", 0) + not_attempted
            diagnostics.append(
                Diagnostic(
                    level=DiagnosticLevel.WARNING,
                    code="PORTABILITY_BUDGET_EXHAUSTED",
                    message=self._redactor.redact(stop_reason),
                )
            )
        except Exception as error:  # pragma: no cover - defensive, must not escape
            return _aborted_result(
                started=started,
                diagnostics=diagnostics,
                scanned=scanned,
                considered=len(entries),
                excluded=excluded,
                skipped=skipped,
                redactor=self._redactor,
                error=error,
            )

        if stop_reason is not None and not diagnostics:
            diagnostics.append(
                Diagnostic(
                    level=DiagnosticLevel.WARNING,
                    code="PORTABILITY_LIMIT_REACHED",
                    message=(
                        f"stopped collecting hardcoded paths: {stop_reason}; "
                        f"{len(entries) - scanned} file(s) were not analysed"
                    ),
                )
            )

        findings = tuple(
            _build_finding(aggregate, self._redactor) for aggregate in _ordered(aggregates)
        )
        rule_results = _build_rule_results(
            findings=findings,
            document_only=document_only,
            incomplete=stop_reason is not None,
            enabled=_rule_filter(context),
        )
        unscanned = len(entries) - scanned
        status = ScannerStatus.success
        if stop_reason is not None or unscanned:
            status = ScannerStatus.partial
        return ScannerResult(
            scanner_id=SCANNER_ID,
            scanner_version=SCANNER_VERSION,
            category=RiskCategory.PORTABILITY,
            status=status,
            findings=findings,
            rule_results=rule_results,
            coverage=CoverageContribution(
                files_considered=len(entries),
                files_scanned=scanned,
                files_excluded=excluded,
                files_unscanned=unscanned,
                skipped_reasons=skipped,
                limitations=_limitations(stop_reason, unscanned),
                engine_statuses={
                    "builtin": EngineStatus.DEGRADED if stop_reason else EngineStatus.OK
                },
            ),
            diagnostics=tuple(diagnostics),
            duration_ms=_elapsed_ms(started),
        )

    # -- internals ---------------------------------------------------------
    def _scan_text(
        self,
        *,
        text: str,
        path: str,
        kind: str,
        aggregates: dict[tuple[str, str], _Aggregate],
        diagnostics: list[Diagnostic],
    ) -> int:
        hits_found = 0
        for line_number, line in _iter_lines(text):
            if hits_found >= MAX_HITS_PER_FILE:
                diagnostics.append(
                    Diagnostic(
                        level=DiagnosticLevel.INFO,
                        code="PORTABILITY_FILE_HIT_LIMIT",
                        message=f"per-file hit limit ({MAX_HITS_PER_FILE}) reached",
                        path=path,
                    )
                )
                break
            if len(line) > MAX_LINE_LENGTH:
                line = line[:MAX_LINE_LENGTH]
            if "\\" not in line and "/" not in line:
                continue
            raw_hits = iter_path_hits(line)
            if not raw_hits:
                continue
            if kind == FileKind.DOCKERFILE and dockerfile_instruction(line) == "WORKDIR":
                # ``WORKDIR /app`` and ``WORKDIR C:\app`` describe the image.
                continue
            comment_at = code_prefix_end(line)
            snippet: str | None = None
            for hit in raw_hits:
                if hit.start >= comment_at:
                    continue
                severity, confidence = _adjust(hit, kind)
                if confidence is None:
                    continue
                identity = normalized_evidence_identity(normalized_snippet=hit.normalized)
                key = (hit.rule_id, identity)
                aggregate = aggregates.get(key)
                if aggregate is None:
                    aggregate = _Aggregate(
                        rule_id=hit.rule_id,
                        identity=identity,
                        severity=severity,
                        confidence=confidence,
                        detail=hit.detail,
                    )
                    aggregates[key] = aggregate
                if snippet is None:
                    snippet = self._redactor.redact(_snippet(line))
                aggregate.add(path, line_number, snippet, severity)
                hits_found += 1
                if hits_found >= MAX_HITS_PER_FILE:
                    break
        return hits_found


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _iter_lines(text: str) -> Iterator[tuple[int, str]]:
    yield from enumerate(text.split("\n"), start=1)


def _skip_reason(error: FileReadError) -> str:
    if isinstance(error, FileTooLargeError):
        return "TOO_LARGE"
    if isinstance(error, FileNotEligibleError):
        return "UNSUPPORTED"
    if isinstance(error, FileDecodeError):
        return "DECODE_FAILED"
    return "DECODE_FAILED"


def _adjust(hit: PathHit, kind: str) -> tuple[Severity, Confidence | None]:
    """Context adjustment. ``None`` confidence means "do not report"."""
    if kind == FileKind.DOCKERFILE and hit.rule_id in _CONTAINER_IMAGE_RULES:
        # ``WORKDIR /home/app`` describes the image, not the host.
        return hit.severity, None
    confidence = hit.confidence
    if kind in {FileKind.TEST, FileKind.EXAMPLE} and confidence is Confidence.HIGH:
        confidence = Confidence.MEDIUM
    return hit.severity, confidence


def dockerfile_instruction(line: str) -> str:
    """Return the Dockerfile instruction keyword of ``line`` (upper case)."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    return stripped.split(None, 1)[0].upper()


def _snippet(line: str) -> str:
    return line.strip()[:SNIPPET_LENGTH]


def _ordered(aggregates: dict[tuple[str, str], _Aggregate]) -> list[_Aggregate]:
    return [
        aggregate
        for _, aggregate in sorted(
            aggregates.items(),
            key=lambda item: (
                item[1].rule_id,
                _SEVERITY_ORDER[item[1].severity],
                item[1].evidence[0].file_path if item[1].evidence else "",
                item[1].identity,
            ),
        )
    ]


def _build_finding(aggregate: _Aggregate, redactor: Redactor) -> Finding:
    rule = RULES[aggregate.rule_id]
    evidence = tuple(aggregate.evidence)
    primary_path = evidence[0].file_path if evidence else None
    fingerprint = build_fingerprint(
        category=RiskCategory.PORTABILITY,
        rule_family=rule.rule_id,
        path=primary_path,
        evidence_identity=aggregate.identity,
    )
    description = (
        f"{rule.description} Detected {aggregate.detail} in {aggregate.occurrences} "
        "location(s); the evidence snippet is redacted before it leaves the scanner."
    )
    return Finding(
        id=uuid.uuid5(_NAMESPACE, f"{rule.rule_id}|{fingerprint}"),
        rule_id=rule.rule_id,
        category=RiskCategory.PORTABILITY,
        severity=aggregate.severity,
        confidence=aggregate.confidence,
        title=redactor.redact(rule.title),
        description=redactor.redact(description),
        evidence=evidence,
        remediation=redactor.redact(rule.remediation),
        fingerprint=fingerprint,
        occurrence_count=max(aggregate.occurrences, len(evidence)),
        sources=(FindingSource.BUILTIN_RULE,),
    )


def _rule_filter(context: ScanContext) -> set[str] | None:
    enabled = context.rule_config.enabled_rules
    if enabled is not None:
        return set(enabled) & set(ALL_RULES)
    disabled = set(context.rule_config.disabled_rules)
    return {rule_id for rule_id in ALL_RULES if rule_id not in disabled}


def _build_rule_results(
    *,
    findings: tuple[Finding, ...],
    document_only: bool,
    incomplete: bool,
    enabled: set[str] | None,
) -> tuple[RuleResult, ...]:
    results: list[RuleResult] = []
    for rule_id in ALL_RULES:
        rule = RULES[rule_id]
        matching = [finding for finding in findings if finding.rule_id == rule_id]
        if enabled is not None and rule_id not in enabled:
            results.append(
                RuleResult(
                    rule_id=rule_id,
                    category=RiskCategory.PORTABILITY,
                    status=RuleStatus.NOT_APPLICABLE,
                    message="rule disabled by the server side rule configuration",
                )
            )
            continue
        if document_only:
            results.append(
                RuleResult(
                    rule_id=rule_id,
                    category=RiskCategory.PORTABILITY,
                    status=RuleStatus.NOT_APPLICABLE,
                    message="the repository contains no code or configuration files",
                )
            )
            continue
        if matching:
            highest = min(matching, key=lambda finding: _SEVERITY_ORDER[finding.severity])
            results.append(
                RuleResult(
                    rule_id=rule_id,
                    category=RiskCategory.PORTABILITY,
                    status=RuleStatus.FAIL,
                    severity=highest.severity,
                    confidence=highest.confidence,
                    message=f"{len(matching)} finding(s), {sum(f.occurrence_count for f in matching)} occurrence(s)",
                    evidence_count=len(matching),
                )
            )
            continue
        results.append(
            RuleResult(
                rule_id=rule_id,
                category=RiskCategory.PORTABILITY,
                status=RuleStatus.NOT_EVALUATED if incomplete else RuleStatus.PASS,
                message=(
                    "analysis stopped before this rule was complete"
                    if incomplete
                    else f"no {rule.title.lower()} detected"
                ),
            )
        )
    return tuple(results)


def _limitations(stop_reason: str | None, unscanned: int) -> tuple[str, ...]:
    limitations: list[str] = []
    if stop_reason is not None:
        limitations.append(f"portability analysis incomplete: {stop_reason}")
    if unscanned:
        limitations.append(f"{unscanned} eligible file(s) could not be read")
    return tuple(limitations)


def _aborted_result(
    *,
    started: float,
    diagnostics: list[Diagnostic],
    scanned: int,
    considered: int,
    excluded: int,
    skipped: dict[str, int],
    redactor: Redactor,
    error: Exception,
) -> ScannerResult:
    diagnostics.append(
        Diagnostic(
            level=DiagnosticLevel.ERROR,
            code="PORTABILITY_INTERNAL_ERROR",
            message=redactor.redact(f"portability scanner aborted: {type(error).__name__}"),
        )
    )
    return ScannerResult(
        scanner_id=SCANNER_ID,
        scanner_version=SCANNER_VERSION,
        category=RiskCategory.PORTABILITY,
        status=ScannerStatus.partial,
        findings=(),
        rule_results=tuple(
            RuleResult(
                rule_id=rule_id,
                category=RiskCategory.PORTABILITY,
                status=RuleStatus.NOT_EVALUATED,
                message="portability scanner aborted",
            )
            for rule_id in ALL_RULES
        ),
        coverage=CoverageContribution(
            files_considered=considered,
            files_scanned=scanned,
            files_excluded=excluded,
            files_unscanned=max(0, considered - scanned),
            skipped_reasons=skipped,
            limitations=("portability scanner aborted before completing all rules",),
            engine_statuses={"builtin": EngineStatus.FAILED},
        ),
        diagnostics=tuple(diagnostics),
        duration_ms=_elapsed_ms(started),
    )


def _elapsed_ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


__all__ = [
    "SCANNER_ID",
    "SCANNER_VERSION",
    "FileKind",
    "PortabilityScanner",
    "classify_path",
    "code_prefix_end",
    "dockerfile_instruction",
]
