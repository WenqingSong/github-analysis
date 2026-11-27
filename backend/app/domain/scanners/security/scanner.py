"""Security scanner (SEC-001 … SEC-010).

Flow
----
1. Custom regex rules read every eligible text file through the frozen
   ``FileReader`` (coverage-accounted, budget-aware).
2. The injected :class:`~app.domain.ports.SecretEngine` (Gitleaks) scans the same
   inventory.  It is optional at the port level but its absence is never
   reported as full coverage.
3. Cross-engine de-duplication merges corroborating hits and turns the rest into
   SEC-010 findings.
4. Every string is redacted before a ``Finding`` is constructed; secrets only
   travel as HMAC digests (``Evidence.evidence_hash``).

Degradation semantics (CONTRACTS.md §2.1, §8.4):

* custom results are always preserved;
* an unavailable/failed/timed-out Gitleaks yields ``partial``, a
  ``limitations`` entry and ``engine_statuses["gitleaks"]`` other than ``OK``;
* a rule that could not be evaluated is ``NOT_EVALUATED`` — never ``PASS``.
"""

from __future__ import annotations

import logging
import re
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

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
from app.domain.models.risk import Finding, SecretScanResult
from app.domain.models.scanning import (
    CoverageContribution,
    Diagnostic,
    RuleResult,
    ScanCancelledError,
    ScanContext,
    ScanDeadlineExceededError,
    ScannerResult,
)
from app.domain.models.snapshot import FileEntry
from app.domain.ports.files import (
    FileDecodeError,
    FileNotEligibleError,
    FileReadError,
    FileTooLargeError,
)
from app.domain.ports.support import Redactor, SecretEngine
from app.domain.scanners.security.context import (
    FileFlags,
    basename,
    classify_file,
    is_env_file_name,
)
from app.domain.scanners.security.dedup import EngineHit, merge_engine_hits
from app.domain.scanners.security.detectors import Candidate, build_context, detect_candidates
from app.domain.scanners.security.findings import (
    CONFIDENCE_ORDER,
    SEVERITY_ORDER,
    FindingAccumulator,
    sanitize_path,
)
from app.domain.scanners.security.placeholders import (
    is_env_reference,
    is_literal_secret,
    is_placeholder,
    strip_literal,
)
from app.domain.scanners.security.rules import (
    ALL_RULES,
    RULES,
    SEC_007_COMMITTED_ENV_FILE,
    SEC_010_GITLEAKS,
    gitleaks_corroborates,
    gitleaks_family,
    gitleaks_severity,
    rule_spec,
)

logger = logging.getLogger("repolens.scanner.security")

SCANNER_ID = "security"
SCANNER_VERSION = "1.0.0"

MAX_HITS_PER_FILE = 100
MAX_HITS_PER_SCAN = 2000
MAX_FINDINGS = 500
MAX_DIAGNOSTICS = 40

_ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?P<value>.*)$")


class _CachedReader:
    """Serve repeated reads from memory (custom rules and the engine share it)."""

    __slots__ = ("_cached", "_failures", "_max_bytes", "_reader", "_texts")

    def __init__(self, reader, *, max_bytes: int = 64 * 1024 * 1024) -> None:
        self._reader = reader
        self._max_bytes = max_bytes
        self._cached = 0
        self._texts: dict[str, str] = {}
        self._failures: dict[str, FileReadError] = {}

    def read_text(self, path: str) -> str:
        cached = self._texts.get(path)
        if cached is not None:
            return cached
        failure = self._failures.get(path)
        if failure is not None:
            raise failure
        try:
            text = self._reader.read_text(path)
        except FileReadError as error:
            self._failures[path] = error
            raise
        if self._cached + len(text) <= self._max_bytes:
            self._texts[path] = text
            self._cached += len(text)
        return text


@dataclass(slots=True)
class _ScanState:
    accumulators: dict[tuple[str, str, str, str], FindingAccumulator]
    env_pending: list[FindingAccumulator]
    env_covered: dict[str, str]
    diagnostics: list[Diagnostic]
    skipped: Counter[str]
    enabled_rules: set[str] = field(default_factory=set)
    scanned: int = 0
    hits: int = 0
    budget_exhausted: bool = False
    hit_limit_reached: bool = False
    finding_limit_reached: bool = False


class SecurityScanner:
    """``Scanner`` implementation for the SECURITY category."""

    scanner_id = SCANNER_ID
    category = RiskCategory.SECURITY
    version = SCANNER_VERSION

    def __init__(
        self,
        engine: SecretEngine,
        redactor: Redactor,
        *,
        max_findings: int = MAX_FINDINGS,
        max_hits_per_file: int = MAX_HITS_PER_FILE,
        max_hits_per_scan: int = MAX_HITS_PER_SCAN,
    ) -> None:
        if engine is None or redactor is None:
            raise TypeError("SecurityScanner requires a SecretEngine and a Redactor")
        self._engine = engine
        self._redactor = redactor
        self._max_findings = max(1, max_findings)
        self._max_hits_per_file = max(1, max_hits_per_file)
        self._max_hits_per_scan = max(1, max_hits_per_scan)

    # -- public API --------------------------------------------------------
    def scan(self, context: ScanContext) -> ScannerResult:
        started = time.monotonic()
        state = _ScanState(
            accumulators={},
            env_pending=[],
            env_covered={},
            diagnostics=[],
            skipped=Counter(),
            enabled_rules=_enabled_rule_set(context),
        )
        entries = tuple(
            entry for entry in context.inventory.files if entry.eligible and entry.is_text
        )
        excluded = context.inventory.total_files - len(entries)
        reader = _CachedReader(context.reader)

        try:
            self._run_custom_rules(context, entries, reader, state)
            engine_status, engine_error, engine_hits = self._run_engine(
                context, entries, reader, state
            )
            merged = self._collect_findings(engine_hits, state)
        except Exception as error:  # pragma: no cover - defensive guard
            return self._aborted_result(
                started=started,
                error=error,
                state=state,
                entries=len(entries),
                excluded=excluded,
            )

        env_findings, env_suppressed = self._resolve_env_findings(merged, state)
        findings = self._finalize_findings([*merged, *env_findings], state)

        unread = len(entries) - state.scanned
        _balance_skipped(
            state.skipped,
            unread,
            reason="TRUNCATED" if state.hit_limit_reached else "DEADLINE_EXCEEDED",
        )
        builtin_status = (
            EngineStatus.DEGRADED
            if state.budget_exhausted or state.hit_limit_reached or state.finding_limit_reached
            else EngineStatus.OK
        )
        if state.finding_limit_reached:
            state.diagnostics.append(
                _diagnostic(
                    DiagnosticLevel.WARNING,
                    "BE04-FINDING-LIMIT",
                    f"finding limit reached ({self._max_findings}); lower-ranked findings were "
                    "not materialised",
                )
            )
        limitations = _limitations(
            engine_status=engine_status,
            engine_error=engine_error,
            unread=unread,
            budget_exhausted=state.budget_exhausted,
            hit_limit=state.hit_limit_reached,
            finding_limit=state.finding_limit_reached,
        )
        rule_results = self._rule_results(
            context=context,
            entries=len(entries),
            findings=findings,
            engine_status=engine_status,
            unread=unread,
            budget_exhausted=state.budget_exhausted,
            truncated=state.hit_limit_reached or state.finding_limit_reached,
            env_suppressed=env_suppressed,
        )
        status = _scanner_status(
            entries=len(entries),
            engine_status=engine_status,
            unread=unread,
            budget_exhausted=state.budget_exhausted,
            hit_limit=state.hit_limit_reached,
            finding_limit=state.finding_limit_reached,
        )

        result = ScannerResult(
            scanner_id=self.scanner_id,
            scanner_version=self.version,
            category=self.category,
            status=status,
            findings=tuple(findings),
            rule_results=rule_results,
            coverage=CoverageContribution(
                files_considered=len(entries),
                files_scanned=state.scanned,
                files_excluded=max(0, excluded),
                files_unscanned=unread,
                skipped_reasons=dict(sorted(state.skipped.items())),
                limitations=limitations,
                engine_statuses={
                    "builtin": builtin_status,
                    "gitleaks": engine_status,
                },
            ),
            diagnostics=tuple(state.diagnostics[:MAX_DIAGNOSTICS]),
            duration_ms=round((time.monotonic() - started) * 1000, 3),
        )
        logger.info(
            "security scan finished",
            extra={
                "context": {
                    "scanner_id": SCANNER_ID,
                    "status": status.value,
                    "findings": len(findings),
                    "files_scanned": state.scanned,
                    "gitleaks": engine_status.value,
                }
            },
        )
        return result

    # -- custom rules ------------------------------------------------------
    def _run_custom_rules(
        self,
        context: ScanContext,
        entries: Sequence[FileEntry],
        reader: _CachedReader,
        state: _ScanState,
    ) -> None:
        for entry in entries:
            try:
                context.check_budget()
            except (ScanCancelledError, ScanDeadlineExceededError) as error:
                state.budget_exhausted = True
                state.diagnostics.append(
                    _diagnostic(
                        DiagnosticLevel.WARNING,
                        "BE04-SECURITY-BUDGET",
                        self._redactor.redact(
                            f"security analysis stopped early ({type(error).__name__}); "
                            "remaining files were not inspected"
                        ),
                    )
                )
                break
            try:
                text = reader.read_text(entry.path)
            except FileReadError as error:
                state.skipped[_skip_reason(error)] += 1
                if classify_file(entry.path).is_env_file:
                    # Committing the file is a risk even when its content
                    # cannot be read; the file-level finding needs no content.
                    self._register_env_file(
                        entry.path,
                        sanitize_path(entry.path, self._redactor),
                        "",
                        False,
                        state,
                    )
                continue

            state.scanned += 1
            file_hits = self._scan_file(entry, text, state)
            if file_hits >= self._max_hits_per_file:
                state.hit_limit_reached = True
                state.diagnostics.append(
                    _diagnostic(
                        DiagnosticLevel.WARNING,
                        "BE04-SECURITY-FILE-LIMIT",
                        f"per-file hit limit ({self._max_hits_per_file}) reached",
                        path=entry.path,
                    )
                )
            if state.hits >= self._max_hits_per_scan:
                state.hit_limit_reached = True
                state.diagnostics.append(
                    _diagnostic(
                        DiagnosticLevel.WARNING,
                        "BE04-SECURITY-SCAN-LIMIT",
                        f"per-scan hit limit ({self._max_hits_per_scan}) reached; "
                        "remaining occurrences were not collected",
                    )
                )
                break

    def _scan_file(self, entry: FileEntry, text: str, state: _ScanState) -> int:
        flags = classify_file(entry.path)
        safe_path = sanitize_path(entry.path, self._redactor)
        context = build_context(entry.path, text)
        candidates = [
            candidate
            for candidate in detect_candidates(context, self._redactor)
            if candidate.rule_id in state.enabled_rules
        ]
        per_file = 0
        for candidate in candidates:
            if per_file >= self._max_hits_per_file or state.hits >= self._max_hits_per_scan:
                break
            self._add_candidate(candidate, safe_path, state)
            per_file += 1
            state.hits += 1
        if flags.is_env_file:
            self._register_env_file(entry.path, safe_path, text, bool(candidates), state)
        return per_file

    def _add_candidate(self, candidate: Candidate, safe_path: str, state: _ScanState) -> None:
        if candidate.rule_id not in state.enabled_rules:
            return
        spec = rule_spec(candidate.rule_id)
        key = (candidate.rule_id, candidate.family, safe_path, candidate.secret_hash)
        accumulator = state.accumulators.get(key)
        if accumulator is None:
            accumulator = FindingAccumulator.for_secret(
                spec,
                path=safe_path,
                secret_hash=candidate.secret_hash,
                severity=candidate.severity,
                confidence=candidate.confidence,
            )
            state.accumulators[key] = accumulator
        accumulator.add_source(spec.source)
        accumulator.add_evidence(
            path=safe_path,
            start_line=candidate.start_line,
            end_line=candidate.end_line,
            snippet=candidate.snippet,
            evidence_hash=candidate.secret_hash,
        )

    def _register_env_file(
        self,
        raw_path: str,
        safe_path: str,
        text: str,
        has_content_findings: bool,
        state: _ScanState,
    ) -> None:
        if SEC_007_COMMITTED_ENV_FILE not in state.enabled_rules:
            return
        if not is_env_file_name(basename(raw_path)):
            return
        if has_content_findings:
            state.env_covered[safe_path] = (
                "the credentials in this file are reported by content rules; the "
                "file-level SEC-007 finding is suppressed to avoid double counting"
            )
            return
        has_literals = _env_has_literal_values(text)
        spec = RULES[SEC_007_COMMITTED_ENV_FILE]
        severity = Severity.HIGH if has_literals else Severity.MEDIUM
        confidence = Confidence.MEDIUM if has_literals else Confidence.LOW
        description = f"{spec.description} " + (
            "The committed file contains non-placeholder values."
            if has_literals
            else "The visible values look like placeholders or environment references, "
            "but the file itself must not be part of the commit."
        )
        accumulator = FindingAccumulator.for_file(
            spec,
            path=safe_path,
            severity=severity,
            confidence=confidence,
            description=description,
        )
        accumulator.add_source(FindingSource.BUILTIN_RULE)
        accumulator.add_evidence(path=safe_path, start_line=None)
        state.env_pending.append(accumulator)

    # -- engine ------------------------------------------------------------
    def _run_engine(
        self,
        context: ScanContext,
        entries: Sequence[FileEntry],
        reader: _CachedReader,
        state: _ScanState,
    ) -> tuple[EngineStatus, str | None, list[EngineHit]]:
        if not entries:
            return EngineStatus.SKIPPED, None, []
        if state.budget_exhausted or context.cancellation.is_cancelled:
            state.diagnostics.append(
                _diagnostic(
                    DiagnosticLevel.WARNING,
                    "BE04-GITLEAKS-SKIPPED",
                    "gitleaks was not executed because the scan budget was exhausted",
                )
            )
            return EngineStatus.DEGRADED, "scan budget exhausted before gitleaks", []

        try:
            available = bool(self._engine.is_available())
        except Exception as error:  # pragma: no cover - defensive
            available = False
            state.diagnostics.append(
                _diagnostic(
                    DiagnosticLevel.ERROR,
                    "BE04-GITLEAKS-PROBE-FAILED",
                    self._redactor.redact(
                        f"secret engine availability probe failed ({type(error).__name__})"
                    ),
                )
            )
        if not available:
            return EngineStatus.UNAVAILABLE, "gitleaks binary is not available", []

        result = self._invoke_engine(context, reader)
        if not result.available:
            error_text = self._redactor.redact(result.error or "secret engine failed")[:1000]
            status = _engine_status(result, error_text)
            level = (
                DiagnosticLevel.WARNING
                if status is not EngineStatus.FAILED
                else DiagnosticLevel.ERROR
            )
            state.diagnostics.append(
                _diagnostic(
                    level,
                    "BE04-GITLEAKS-DEGRADED",
                    f"gitleaks did not complete ({status.value}): {error_text[:200]}",
                )
            )
            return status, error_text, []

        hits = self._engine_hits(result, entries, state)
        return EngineStatus.OK, None, hits

    def _invoke_engine(self, context: ScanContext, reader: _CachedReader) -> SecretScanResult:
        try:
            budget_aware = getattr(self._engine, "scan_with_budget", None)
            if callable(budget_aware):
                return budget_aware(
                    context.inventory,
                    reader,
                    deadline_monotonic=context.deadline_monotonic,
                    cancellation=context.cancellation,
                )
            return self._engine.scan(context.inventory, reader)
        except Exception as error:
            message = self._redactor.redact(f"failed: secret engine raised {type(error).__name__}")
            return SecretScanResult(
                engine_id=getattr(self._engine, "engine_id", "secret-engine"),
                available=False,
                error=message,
            )

    def _engine_hits(
        self,
        result: SecretScanResult,
        entries: Sequence[FileEntry],
        state: _ScanState,
    ) -> list[EngineHit]:
        allowed = {entry.path for entry in entries}
        hits: list[EngineHit] = []
        for match in result.matches:
            if match.path not in allowed:
                state.diagnostics.append(
                    _diagnostic(
                        DiagnosticLevel.WARNING,
                        "BE04-GITLEAKS-UNKNOWN-PATH",
                        "gitleaks reported a path outside the scanned inventory; the match was "
                        "discarded",
                    )
                )
                continue
            rule_id = match.rule_id
            if rule_id.lower().startswith("gitleaks."):
                rule_id = rule_id[9:]
            corroborating = gitleaks_corroborates(rule_id)
            if (corroborating is not None and corroborating not in state.enabled_rules) or (
                corroborating is None and SEC_010_GITLEAKS not in state.enabled_rules
            ):
                state.diagnostics.append(
                    _diagnostic(
                        DiagnosticLevel.INFO,
                        "BE04-GITLEAKS-RULE-DISABLED",
                        f"gitleaks rule '{rule_id}' is disabled by the server side rule "
                        "configuration",
                    )
                )
                continue
            flags = classify_file(match.path)
            severity, confidence = gitleaks_severity(rule_id)
            confidence = _downgrade(confidence, flags)
            safe_path = sanitize_path(match.path, self._redactor)
            snippet = self._redactor.redact(match.snippet)[:300].strip() or "<REDACTED>"
            hits.append(
                EngineHit(
                    rule_id=rule_id,
                    family=gitleaks_family(rule_id),
                    path=safe_path,
                    start_line=match.line,
                    end_line=match.line,
                    secret_hash=match.secret_hash.lower(),
                    snippet=snippet,
                    severity=severity,
                    confidence=confidence,
                    entropy=match.entropy,
                )
            )
        return hits

    # -- aggregation -------------------------------------------------------
    def _collect_findings(
        self,
        engine_hits: Sequence[EngineHit],
        state: _ScanState,
    ) -> list[FindingAccumulator]:
        custom = list(state.accumulators.values())
        standalone, report = merge_engine_hits(custom, engine_hits)
        if SEC_010_GITLEAKS not in state.enabled_rules:
            standalone = []
        if report.merged:
            state.diagnostics.append(
                _diagnostic(
                    DiagnosticLevel.INFO,
                    "BE04-CROSS-ENGINE-MERGED",
                    f"{report.merged} gitleaks match(es) corroborated RepoLens custom rules",
                )
            )
        return custom + standalone

    def _finalize_findings(
        self,
        accumulators: Sequence[FindingAccumulator],
        state: _ScanState,
    ) -> list[Finding]:
        findings = [accumulator.build(self._redactor) for accumulator in accumulators]
        findings.sort(key=_finding_sort_key)
        if len(findings) > self._max_findings:
            state.finding_limit_reached = True
            findings = findings[: self._max_findings]
        return findings

    def _resolve_env_findings(
        self,
        accumulators: Sequence[FindingAccumulator],
        state: _ScanState,
    ) -> tuple[list[FindingAccumulator], dict[str, str]]:
        """Suppress SEC-007 for files whose credentials are already reported.

        The file-level risk and the content-level risk are different evidence;
        reporting both for the same file would double-deduct the same exposure.
        """
        content_paths = {
            accumulator.path
            for accumulator in accumulators
            if accumulator.rule_id != SEC_007_COMMITTED_ENV_FILE
        }
        accepted: list[FindingAccumulator] = []
        suppressed: dict[str, str] = dict(state.env_covered)
        for accumulator in state.env_pending:
            if accumulator.path in content_paths:
                suppressed[accumulator.path] = (
                    "the credentials in this file are reported by content rules; the "
                    "file-level SEC-007 finding is suppressed to avoid double counting"
                )
                continue
            accepted.append(accumulator)
        if suppressed:
            state.diagnostics.append(
                _diagnostic(
                    DiagnosticLevel.INFO,
                    "BE04-ENV-FILE-SUPPRESSED",
                    f"{len(suppressed)} committed .env file(s) are covered by content findings",
                )
            )
        return accepted, suppressed

    # -- rule results ------------------------------------------------------
    def _rule_results(
        self,
        *,
        context: ScanContext,
        entries: int,
        findings: Sequence[Finding],
        engine_status: EngineStatus,
        unread: int,
        budget_exhausted: bool,
        truncated: bool,
        env_suppressed: dict[str, str],
    ) -> tuple[RuleResult, ...]:
        by_rule: dict[str, list[Finding]] = {}
        for finding in findings:
            by_rule.setdefault(finding.rule_id, []).append(finding)
        results: list[RuleResult] = []
        for rule_id in ALL_RULES:
            spec = RULES[rule_id]
            matches = by_rule.get(rule_id, [])
            if not _rule_enabled(context, rule_id):
                results.append(
                    _rule_result(
                        rule_id,
                        RuleStatus.NOT_APPLICABLE,
                        "rule disabled by the server side rule configuration",
                    )
                )
                continue
            if entries == 0:
                results.append(
                    _rule_result(
                        rule_id,
                        RuleStatus.NOT_APPLICABLE,
                        "the inventory contains no scannable text files",
                    )
                )
                continue
            if matches:
                highest_severity = min(
                    matches, key=lambda item: SEVERITY_ORDER[item.severity]
                ).severity
                highest_confidence = min(
                    matches, key=lambda item: CONFIDENCE_ORDER[item.confidence]
                ).confidence
                results.append(
                    RuleResult(
                        rule_id=rule_id,
                        category=self.category,
                        status=RuleStatus.FAIL,
                        severity=highest_severity,
                        confidence=highest_confidence,
                        message=(
                            f"{len(matches)} finding(s), "
                            f"{sum(item.occurrence_count for item in matches)} occurrence(s)"
                        )[:1000],
                        evidence_count=len(matches),
                    )
                )
                continue
            if rule_id == SEC_010_GITLEAKS and engine_status is not EngineStatus.OK:
                results.append(
                    _rule_result(
                        rule_id,
                        RuleStatus.NOT_EVALUATED,
                        f"gitleaks did not complete ({engine_status.value}); supplemental "
                        "detection could not run",
                    )
                )
                continue
            if budget_exhausted:
                results.append(
                    _rule_result(
                        rule_id,
                        RuleStatus.NOT_EVALUATED,
                        "the scan budget was exhausted before this rule completed",
                    )
                )
                continue
            if unread:
                results.append(
                    _rule_result(
                        rule_id,
                        RuleStatus.NOT_EVALUATED,
                        f"{unread} eligible file(s) could not be read; absence of evidence "
                        "cannot be claimed",
                    )
                )
                continue
            if truncated:
                results.append(
                    _rule_result(
                        rule_id,
                        RuleStatus.NOT_EVALUATED,
                        "a safety limit truncated security collection; absence of evidence "
                        "cannot be claimed",
                    )
                )
                continue
            if rule_id == SEC_007_COMMITTED_ENV_FILE and env_suppressed:
                results.append(
                    _rule_result(
                        rule_id,
                        RuleStatus.PASS,
                        "committed .env files are already reported through content rules; "
                        "the file-level rule adds no separate finding",
                    )
                )
                continue
            results.append(
                _rule_result(rule_id, RuleStatus.PASS, f"no {spec.title.lower()} detected")
            )
        return tuple(results)

    # -- failure -----------------------------------------------------------
    def _aborted_result(
        self,
        *,
        started: float,
        error: Exception,
        state: _ScanState,
        entries: int,
        excluded: int,
    ) -> ScannerResult:
        message = self._redactor.redact(f"security scanner aborted: {type(error).__name__}")[:1000]
        state.diagnostics.append(
            _diagnostic(DiagnosticLevel.ERROR, "BE04-SECURITY-INTERNAL", message)
        )
        unread = max(0, entries - state.scanned)
        return ScannerResult(
            scanner_id=self.scanner_id,
            scanner_version=self.version,
            category=self.category,
            status=ScannerStatus.failed,
            findings=(),
            rule_results=tuple(
                _rule_result(rule_id, RuleStatus.NOT_EVALUATED, message) for rule_id in ALL_RULES
            ),
            coverage=CoverageContribution(
                files_considered=entries,
                files_scanned=state.scanned,
                files_excluded=max(0, excluded),
                files_unscanned=unread,
                skipped_reasons=dict(sorted(state.skipped.items())),
                limitations=("security analysis aborted before completing all rules",),
                engine_statuses={
                    "builtin": EngineStatus.FAILED,
                    "gitleaks": EngineStatus.SKIPPED,
                },
            ),
            diagnostics=tuple(state.diagnostics[:MAX_DIAGNOSTICS]),
            duration_ms=round((time.monotonic() - started) * 1000, 3),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _skip_reason(error: FileReadError) -> str:
    if isinstance(error, FileTooLargeError):
        return "TOO_LARGE"
    if isinstance(error, FileNotEligibleError):
        return "UNSUPPORTED"
    if isinstance(error, FileDecodeError):
        return "DECODE_FAILED"
    return "UNSUPPORTED"


def _engine_status(result: SecretScanResult, error_text: str) -> EngineStatus:
    lowered = error_text.lower()
    if lowered.startswith("unavailable"):
        return EngineStatus.UNAVAILABLE
    if lowered.startswith(("timeout", "cancelled")):
        return EngineStatus.DEGRADED
    if not result.available and not result.matches:
        return EngineStatus.FAILED
    return EngineStatus.DEGRADED


def _downgrade(confidence: Confidence, flags: FileFlags) -> Confidence:
    if not flags.is_low_signal_context:
        return confidence
    if confidence is Confidence.HIGH:
        return Confidence.MEDIUM
    return confidence


def _enabled_rule_set(context: ScanContext) -> set[str]:
    config = context.rule_config
    if config.enabled_rules is not None:
        return set(config.enabled_rules)
    disabled = set(config.disabled_rules)
    return {rule_id for rule_id in ALL_RULES if rule_id not in disabled}


def _rule_enabled(context: ScanContext, rule_id: str) -> bool:
    return rule_id in _enabled_rule_set(context)


def _rule_result(rule_id: str, status: RuleStatus, message: str) -> RuleResult:
    return RuleResult(
        rule_id=rule_id,
        category=RiskCategory.SECURITY,
        status=status,
        message=message[:1000],
    )


def _diagnostic(
    level: DiagnosticLevel,
    code: str,
    message: str,
    *,
    path: str | None = None,
) -> Diagnostic:
    return Diagnostic(
        level=level,
        code=code[:80],
        message=message[:1000] or "security diagnostic",
        path=path,
    )


def _balance_skipped(skipped: Counter[str], unread: int, *, reason: str) -> None:
    missing = unread - sum(skipped.values())
    if missing > 0:
        skipped[reason] += missing


def _limitations(
    *,
    engine_status: EngineStatus,
    engine_error: str | None,
    unread: int,
    budget_exhausted: bool,
    hit_limit: bool,
    finding_limit: bool,
) -> tuple[str, ...]:
    limitations: list[str] = []
    if engine_status is not EngineStatus.OK and engine_status is not EngineStatus.SKIPPED:
        detail = f": {engine_error[:200]}" if engine_error else ""
        limitations.append(f"gitleaks coverage is {engine_status.value}{detail}")
    if unread:
        limitations.append(f"{unread} eligible file(s) could not be inspected")
    if budget_exhausted:
        limitations.append("the scan deadline interrupted security analysis")
    if hit_limit:
        limitations.append("occurrence collection hit a safety limit")
    if finding_limit:
        limitations.append("finding collection hit a safety limit; results are truncated")
    return tuple(limitations)


def _scanner_status(
    *,
    entries: int,
    engine_status: EngineStatus,
    unread: int,
    budget_exhausted: bool,
    hit_limit: bool,
    finding_limit: bool,
) -> ScannerStatus:
    if unread or budget_exhausted or hit_limit or finding_limit:
        return ScannerStatus.partial
    if entries and engine_status is not EngineStatus.OK:
        return ScannerStatus.partial
    return ScannerStatus.success


def _finding_sort_key(finding: Finding) -> tuple:
    return (
        SEVERITY_ORDER[finding.severity],
        CONFIDENCE_ORDER[finding.confidence],
        _primary_path(finding),
        finding.rule_id,
        finding.fingerprint,
    )


def _primary_path(finding: Finding) -> str:
    for evidence in finding.evidence:
        if evidence.file_path:
            return evidence.file_path
    return ""


def _env_has_literal_values(text: str) -> bool:
    for line in text.split("\n"):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_ASSIGNMENT.match(line)
        if match is None:
            continue
        value = strip_literal(match.group("value").strip())
        if not value or is_placeholder(value) or is_env_reference(value):
            continue
        if is_literal_secret(value, min_length=3, min_entropy=2.0):
            return True
    return False


__all__ = ["SCANNER_ID", "SCANNER_VERSION", "SecurityScanner"]
