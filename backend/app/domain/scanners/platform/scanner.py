"""Cross-platform (Windows) compatibility scanner (PLT-001 … PLT-006).

The scanner answers "how Windows-bound is this repository?" without assuming
that any Windows artefact is fatal:

* a ``.ps1`` that targets PowerShell 7 is reported with ``INFO`` severity;
* Windows scripts that coexist with POSIX/container/Make automation are ``LOW``;
* Windows scripts that are the *only* automation entry point are ``MEDIUM``;
* ``.sln`` files, backslash separators and dependency names containing "win"
  are not platform evidence (``darwin``/``window``/``winter`` are covered by
  tests).

Hard-coded absolute paths are BE-04's PORTABILITY rules and are not duplicated
here.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, replace
from typing import Final

from app.domain.enums import (
    Confidence,
    DiagnosticLevel,
    EngineStatus,
    ManifestKind,
    RiskCategory,
    RuleStatus,
    ScannerStatus,
    Severity,
)
from app.domain.models.scanning import (
    Diagnostic,
    ScanCancelledError,
    ScanContext,
    ScanDeadlineExceededError,
    ScannerResult,
)
from app.domain.models.snapshot import FileEntry
from app.domain.scanners.completeness.readme import find_readme
from app.domain.scanners.technology.manifests import ParsedManifest, parse_manifest
from app.domain.scanners.technology.markers import classify_manifest, is_readme_name
from app.domain.scanners.technology.support import (
    ReadSession,
    RuleDefinition,
    RuleOutcome,
    basename,
    is_documentation_context,
    is_ignored_path,
    make_diagnostic,
    make_evidence,
    make_finding,
    make_rule_result,
)

from .commands import CommandHit, is_command_surface, scan_commands
from .dependencies import (
    ApiHit,
    DependencyHit,
    find_windows_dependencies,
    is_source_surface,
    scan_windows_apis,
)
from .rules import (
    ALL_PLATFORM_RULES,
    PLT_001_WINDOWS_BATCH,
    PLT_002_WINDOWS_CMD,
    PLT_003_POWERSHELL_SCRIPT,
    PLT_004_VBSCRIPT,
    PLT_005_WINDOWS_COMMANDS,
    PLT_006_WINDOWS_DEPENDENCIES,
)
from .scripts import (
    ScriptInventory,
    ScriptRecord,
    collect_scripts,
    mentions_cross_platform,
)

SCANNER_ID: Final[str] = "platform"
SCANNER_VERSION: Final[str] = "1.0.0"

_BUDGET_CHECK_INTERVAL: Final[int] = 25
_MAX_EVIDENCE: Final[int] = 20

_MAKE_RUN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(run|start|dev|serve|start-dev|dev-server)\s*:", re.MULTILINE
)


class PlatformScanner:
    """Synchronous ``Scanner`` implementation for the PLATFORM dimension."""

    scanner_id = SCANNER_ID
    category = RiskCategory.PLATFORM
    version = SCANNER_VERSION

    def __init__(
        self,
        *,
        max_manifests: int = 80,
        max_command_files: int = 200,
        max_script_reads: int = 60,
    ) -> None:
        self._max_manifests = max(1, max_manifests)
        self._max_command_files = max(0, max_command_files)
        self._max_script_reads = max(0, max_script_reads)

    # -- Scanner port ------------------------------------------------------
    def scan(self, context: ScanContext) -> ScannerResult:
        started = time.monotonic()
        diagnostics: list[Diagnostic] = []
        entries = tuple(
            entry for entry in context.inventory.files if not is_ignored_path(entry.path)
        )
        excluded = sum(1 for entry in entries if not entry.eligible)

        if context.technology.is_documentation_only:
            session = ReadSession(context.reader)
            results = tuple(
                make_rule_result(
                    definition,
                    self.category,
                    RuleStatus.NOT_APPLICABLE,
                    message=(
                        "Documentation-only repository: the PLATFORM dimension does not apply "
                        "(see CONTRACTS.md §5.3)."
                    ),
                )
                for definition in ALL_PLATFORM_RULES
                if _rule_enabled(context, definition.rule_id)
            )
            return ScannerResult(
                scanner_id=self.scanner_id,
                scanner_version=self.version,
                category=self.category,
                status=ScannerStatus.success,
                rule_results=results,
                coverage=session.coverage(excluded_files=excluded),
                diagnostics=(),
                duration_ms=(time.monotonic() - started) * 1000,
            )

        session = ReadSession(context.reader, planned=self._plan(entries))

        try:
            context.check_budget()
        except (ScanCancelledError, ScanDeadlineExceededError) as error:
            return self._aborted(context, session, excluded, diagnostics, error, started)

        try:
            bundle = self._prepare(context, session, entries, diagnostics)
        except (ScanCancelledError, ScanDeadlineExceededError) as error:
            return self._aborted(context, session, excluded, diagnostics, error, started)

        rule_results = []
        findings = []
        engine_status = EngineStatus.OK
        aborted_reason: str | None = None

        for definition in ALL_PLATFORM_RULES:
            if not _rule_enabled(context, definition.rule_id):
                continue
            if aborted_reason is not None:
                rule_results.append(
                    make_rule_result(
                        definition,
                        self.category,
                        RuleStatus.NOT_EVALUATED,
                        message=aborted_reason,
                    )
                )
                continue
            try:
                context.check_budget()
            except (ScanCancelledError, ScanDeadlineExceededError) as error:
                aborted_reason = _abort_message(error)
                session.abandon_remaining("DEADLINE_EXCEEDED")
                diagnostics.append(
                    make_diagnostic(
                        DiagnosticLevel.WARNING,
                        "BE03-BUDGET-EXHAUSTED",
                        f"{aborted_reason}; remaining platform rules were not evaluated.",
                    )
                )
                rule_results.append(
                    make_rule_result(
                        definition,
                        self.category,
                        RuleStatus.NOT_EVALUATED,
                        message=aborted_reason,
                    )
                )
                continue

            rule_started = time.monotonic()
            try:
                outcome = self._evaluate(definition, bundle)
            except Exception as error:
                engine_status = EngineStatus.DEGRADED
                diagnostics.append(
                    make_diagnostic(
                        DiagnosticLevel.ERROR,
                        "BE03-PLATFORM-RULE-FAILED",
                        f"{definition.rule_id} could not be evaluated: {type(error).__name__}",
                    )
                )
                outcome = RuleOutcome(
                    definition,
                    RuleStatus.NOT_EVALUATED,
                    f"{definition.rule_id} could not be evaluated ({type(error).__name__})",
                )
            duration_ms = (time.monotonic() - rule_started) * 1000
            rule_results.append(outcome.result(self.category, duration_ms))
            findings.extend(outcome.findings)

        # A rule that could not be evaluated always degrades coverage (CONTRACTS.md §2.1).
        if engine_status is EngineStatus.OK and any(
            result.status is RuleStatus.NOT_EVALUATED for result in rule_results
        ):
            engine_status = EngineStatus.DEGRADED
        status = ScannerStatus.success
        if (
            aborted_reason is not None
            or session.unscanned_count
            or engine_status is not EngineStatus.OK
        ):
            status = ScannerStatus.partial

        return ScannerResult(
            scanner_id=self.scanner_id,
            scanner_version=self.version,
            category=self.category,
            status=status,
            findings=tuple(findings),
            rule_results=tuple(rule_results),
            coverage=session.coverage(excluded_files=excluded, engine_status=engine_status),
            diagnostics=tuple(diagnostics),
            duration_ms=(time.monotonic() - started) * 1000,
        )

    # -- preparation -------------------------------------------------------
    def _plan(self, entries: tuple[FileEntry, ...]) -> tuple[str, ...]:
        planned: list[str] = []
        surfaces: list[str] = []
        sources: list[str] = []
        for entry in entries:
            name = basename(entry.path).lower()
            marker = _manifest_kind(name)
            if marker is not None or name in {"makefile", "gnumakefile"} or is_readme_name(name):
                planned.append(entry.path)
            if is_command_surface(entry.path):
                surfaces.append(entry.path)
            elif is_source_surface(entry.path):
                sources.append(entry.path)
        planned.extend(sorted(surfaces)[: self._max_command_files])
        planned.extend(sorted(sources)[: self._max_command_files])
        return tuple(dict.fromkeys(planned))

    def _prepare(
        self,
        context: ScanContext,
        session: ReadSession,
        entries: tuple[FileEntry, ...],
        diagnostics: list[Diagnostic],
    ) -> _Bundle:
        manifests = self._manifests(session, entries, diagnostics)
        readme_hint = self._readme_hint(session, entries)
        scripts = collect_scripts(
            entries,
            read=lambda path: session.read(path).text,
            max_reads=self._max_script_reads,
            readme_cross_platform_hint=readme_hint,
        )
        scripts = replace(
            scripts,
            has_container=_has_container(entries),
            has_procfile=_has_file(entries, "procfile"),
            has_makefile=self._has_make_run_target(session, entries),
            has_start_script=any(
                manifest.kind is ManifestKind.PACKAGE_JSON
                and {"start", "dev", "serve", "preview"}.intersection(manifest.scripts)
                for manifest in manifests
                if manifest.parsed
            ),
        )

        all_surfaces = sorted(entry.path for entry in entries if is_command_surface(entry.path))
        surface_set = set(all_surfaces)
        all_other_sources = sorted(
            entry.path
            for entry in entries
            if is_source_surface(entry.path) and entry.path not in surface_set
        )
        surfaces = all_surfaces[: self._max_command_files]
        other_sources = all_other_sources[: self._max_command_files]
        skipped = (len(all_surfaces) - len(surfaces)) + (
            len(all_other_sources) - len(other_sources)
        )
        if skipped > 0:
            # Truncation is a deterministic bound, not a failure, but the report must
            # say which work was never attempted (CONTRACTS.md §8.4 limitations).
            session.note(
                f"platform: {skipped} automation/source file(s) beyond the inspection cap "
                f"(max_command_files={self._max_command_files}) were not inspected for "
                "Windows-only commands or APIs"
            )
        command_hits: list[CommandHit] = []
        api_hits: list[ApiHit] = []
        for index, path in enumerate((*surfaces, *other_sources)):
            if index % _BUDGET_CHECK_INTERVAL == 0:
                context.check_budget()
            result = session.read(path)
            if result.text is None:
                continue
            command_hits.extend(scan_commands(path, result.text))
            if is_source_surface(path):
                api_hits.extend(scan_windows_apis(path, result.text))

        return _Bundle(
            manifests=manifests,
            scripts=scripts,
            command_hits=tuple(command_hits),
            command_surfaces=len(surfaces),
            dependency_hits=find_windows_dependencies(manifests),
            api_hits=tuple(api_hits),
        )

    def _manifests(
        self,
        session: ReadSession,
        entries: tuple[FileEntry, ...],
        diagnostics: list[Diagnostic],
    ) -> tuple[ParsedManifest, ...]:
        candidates = sorted(
            (entry for entry in entries if _manifest_kind(basename(entry.path)) is not None),
            key=lambda item: item.path,
        )[: self._max_manifests]
        reader = session.as_reader()
        manifests = tuple(parse_manifest(entry, reader) for entry in candidates)
        for manifest in manifests:
            if manifest.parsed:
                continue
            diagnostics.append(
                make_diagnostic(
                    DiagnosticLevel.WARNING,
                    "BE03-MANIFEST-UNPARSABLE",
                    f"{manifest.path} could not be parsed: {manifest.manifest.parse_error}",
                    path=manifest.path,
                )
            )
        return manifests

    def _readme_hint(self, session: ReadSession, entries: tuple[FileEntry, ...]) -> bool:
        path = find_readme((entry.path for entry in entries), "")
        if path is None:
            return False
        result = session.read(path)
        return result.text is not None and mentions_cross_platform(result.text)

    def _has_make_run_target(self, session: ReadSession, entries: tuple[FileEntry, ...]) -> bool:
        for entry in entries:
            if basename(entry.path).lower() in {"makefile", "gnumakefile"}:
                result = session.read(entry.path)
                if result.text is not None and _MAKE_RUN_RE.search(result.text):
                    return True
        return False

    # -- rules -------------------------------------------------------------
    def _evaluate(self, definition: RuleDefinition, bundle: _Bundle) -> RuleOutcome:
        if definition.rule_id == PLT_001_WINDOWS_BATCH.rule_id:
            return self._script_rule(definition, bundle, bundle.scripts.bat, ".bat", "batch")
        if definition.rule_id == PLT_002_WINDOWS_CMD.rule_id:
            return self._script_rule(definition, bundle, bundle.scripts.cmd, ".cmd", "command")
        if definition.rule_id == PLT_003_POWERSHELL_SCRIPT.rule_id:
            return self._powershell_rule(definition, bundle)
        if definition.rule_id == PLT_004_VBSCRIPT.rule_id:
            return self._script_rule(definition, bundle, bundle.scripts.vbs, ".vbs", "VBScript")
        if definition.rule_id == PLT_005_WINDOWS_COMMANDS.rule_id:
            return self._command_rule(definition, bundle)
        if definition.rule_id == PLT_006_WINDOWS_DEPENDENCIES.rule_id:
            return self._dependency_rule(definition, bundle)
        raise ValueError(f"unsupported platform rule: {definition.rule_id}")

    def _script_rule(
        self,
        definition: RuleDefinition,
        bundle: _Bundle,
        records: tuple[ScriptRecord, ...],
        suffix: str,
        label: str,
    ) -> RuleOutcome:
        if not records:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                f"No Windows {label} script ({suffix}) found.",
            )
        sole = bundle.scripts.windows_only_automation
        documentation = all(is_documentation_context(record.path) for record in records)
        if documentation:
            severity, confidence = Severity.LOW, Confidence.LOW
            context_note = "the scripts live in documentation/example paths"
        elif sole:
            severity, confidence = Severity.MEDIUM, Confidence.HIGH
            context_note = (
                "Windows scripts are the only automation entry points, so the project "
                "cannot be built or started on Linux/macOS without them"
            )
        else:
            severity, confidence = Severity.LOW, Confidence.MEDIUM
            context_note = (
                "POSIX/container/Make/package-script automation exists alongside them, so "
                "the project is not Windows-only"
            )
        evidence = [make_evidence(record.path, line=1) for record in records[:_MAX_EVIDENCE]]
        finding = make_finding(
            definition=definition,
            category=self.category,
            description=(
                f"{len(records)} Windows {label} script(s) ({suffix}) are committed: "
                + ", ".join(record.path for record in records[:5])
                + f". {context_note}."
            ),
            evidence=evidence,
            anchor_path=records[0].path,
            identity_key=f"{definition.rule_id}:{label}",
            severity=severity,
            confidence=confidence,
            occurrence_count=len(records),
        )
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            f"{len(records)} Windows {suffix} script(s) found; {context_note}.",
            [finding],
        )

    def _powershell_rule(self, definition: RuleDefinition, bundle: _Bundle) -> RuleOutcome:
        records = bundle.scripts.ps1
        if not records:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                "No PowerShell script (.ps1) found.",
            )
        cross_platform = all(record.cross_platform for record in records)
        documentation = all(is_documentation_context(record.path) for record in records)
        if documentation:
            severity, confidence = Severity.LOW, Confidence.LOW
            note = "the scripts live in documentation/example paths"
        elif cross_platform:
            severity, confidence = Severity.INFO, Confidence.MEDIUM
            note = (
                "the scripts target PowerShell 7 (pwsh), which runs on Linux and macOS, so "
                "the extension alone is not a portability blocker"
            )
        elif bundle.scripts.windows_only_automation:
            severity, confidence = Severity.MEDIUM, Confidence.MEDIUM
            note = "PowerShell scripts are the only automation entry points"
        else:
            severity, confidence = Severity.LOW, Confidence.MEDIUM
            note = "POSIX/container automation exists alongside the PowerShell scripts"
        finding = make_finding(
            definition=definition,
            category=self.category,
            description=(
                f"{len(records)} PowerShell script(s) are committed: "
                + ", ".join(record.path for record in records[:5])
                + f". {note}."
            ),
            evidence=[make_evidence(record.path, line=1) for record in records[:_MAX_EVIDENCE]],
            anchor_path=records[0].path,
            identity_key=f"{definition.rule_id}:ps1",
            severity=severity,
            confidence=confidence,
            occurrence_count=len(records),
        )
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            f"{len(records)} PowerShell script(s) found; {note}.",
            [finding],
        )

    def _command_rule(self, definition: RuleDefinition, bundle: _Bundle) -> RuleOutcome:
        if bundle.command_surfaces == 0:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "No automation surface (script, Dockerfile, Makefile, CI file, entry module) "
                "was available to inspect.",
            )
        if not bundle.command_hits:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                f"No Windows-only commands found in {bundle.command_surfaces} automation "
                "surface(s).",
            )
        grouped: dict[str, list[CommandHit]] = {}
        for hit in bundle.command_hits:
            grouped.setdefault(hit.key, []).append(hit)

        findings = []
        for key in sorted(grouped):
            hits = grouped[key]
            documentation = all(is_documentation_context(hit.path) for hit in hits)
            severity = Severity.LOW if documentation else Severity.MEDIUM
            confidence = Confidence.LOW if documentation else Confidence.HIGH
            findings.append(
                make_finding(
                    definition=definition,
                    category=self.category,
                    description=(
                        f"Windows-only command '{hits[0].matched or hits[0].description}' "
                        f"({hits[0].description}) appears {len(hits)} time(s) "
                        f"(first at {hits[0].path}:{hits[0].line}). "
                        "These commands are not available in POSIX shells."
                    ),
                    evidence=[
                        make_evidence(hit.path, line=hit.line, snippet=hit.snippet)
                        for hit in hits[:_MAX_EVIDENCE]
                    ],
                    anchor_path=hits[0].path,
                    identity_key=f"{definition.rule_id}:{key}",
                    severity=severity,
                    confidence=confidence,
                    occurrence_count=len(hits),
                )
            )
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            f"{len(grouped)} distinct Windows-only command(s) found in automation surfaces.",
            findings,
        )

    def _dependency_rule(self, definition: RuleDefinition, bundle: _Bundle) -> RuleOutcome:
        if not bundle.dependency_hits and not bundle.api_hits:
            if not bundle.manifests and not bundle.command_surfaces:
                return RuleOutcome(
                    definition,
                    RuleStatus.NOT_APPLICABLE,
                    "No dependency manifest or source file was available to inspect.",
                )
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                f"No Windows-only dependency or system interface found in "
                f"{len(bundle.manifests)} manifest(s).",
            )

        findings = []
        grouped: dict[str, list[DependencyHit]] = {}
        for hit in bundle.dependency_hits:
            grouped.setdefault(f"{hit.kind}:{hit.name}", []).append(hit)
        for group_key in sorted(grouped):
            hits = grouped[group_key]
            mandatory = any(hit.mandatory for hit in hits)
            documentation = all(is_documentation_context(hit.path) for hit in hits)
            severity = (
                Severity.LOW if documentation else (Severity.HIGH if mandatory else Severity.LOW)
            )
            confidence = (
                Confidence.LOW
                if documentation
                else (Confidence.HIGH if mandatory else Confidence.MEDIUM)
            )
            findings.append(
                make_finding(
                    definition=definition,
                    category=self.category,
                    description=(
                        f"'{hits[0].name}' ({hits[0].detail}) is declared in "
                        f"{', '.join(sorted({hit.path for hit in hits})[:3])}. "
                        + (
                            "It is a mandatory Windows-only dependency, so the project cannot "
                            "run on Linux/macOS as declared."
                            if mandatory and not documentation
                            else "It is optional or platform-gated, so it limits portability "
                            "only when the Windows extra is enabled."
                        )
                    ),
                    evidence=[make_evidence(hit.path) for hit in hits[:_MAX_EVIDENCE]],
                    anchor_path=hits[0].path,
                    identity_key=f"{definition.rule_id}:{group_key}",
                    severity=severity,
                    confidence=confidence,
                    occurrence_count=len(hits),
                )
            )

        api_grouped: dict[str, list[ApiHit]] = {}
        for hit in bundle.api_hits:
            api_grouped.setdefault(hit.key, []).append(hit)
        for key in sorted(api_grouped):
            hits = api_grouped[key]
            documentation = all(is_documentation_context(hit.path) for hit in hits)
            findings.append(
                make_finding(
                    definition=definition,
                    category=self.category,
                    description=(
                        f"Source code uses the Windows-only API '{key}' "
                        f"({len(hits)} occurrence(s), first at {hits[0].path}:{hits[0].line}) "
                        "without an explicit platform guard."
                    ),
                    evidence=[
                        make_evidence(hit.path, line=hit.line, snippet=hit.snippet)
                        for hit in hits[:_MAX_EVIDENCE]
                    ],
                    anchor_path=hits[0].path,
                    identity_key=f"{definition.rule_id}:api:{key}",
                    severity=Severity.LOW if documentation else Severity.MEDIUM,
                    confidence=Confidence.LOW if documentation else Confidence.HIGH,
                    occurrence_count=len(hits),
                )
            )

        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            f"{len(grouped) + len(api_grouped)} Windows-only dependency/interface group(s) found.",
            findings,
        )

    # -- aborted -----------------------------------------------------------
    def _aborted(
        self,
        context: ScanContext,
        session: ReadSession,
        excluded: int,
        diagnostics: list[Diagnostic],
        error: Exception,
        started: float,
    ) -> ScannerResult:
        message = _abort_message(error)
        session.abandon_remaining("DEADLINE_EXCEEDED")
        diagnostics.append(
            make_diagnostic(
                DiagnosticLevel.WARNING,
                "BE03-BUDGET-EXHAUSTED",
                f"{message}; the platform scanner stopped before evaluating its rules.",
            )
        )
        results = tuple(
            make_rule_result(
                definition,
                self.category,
                RuleStatus.NOT_EVALUATED,
                message=message,
            )
            for definition in ALL_PLATFORM_RULES
            if _rule_enabled(context, definition.rule_id)
        )
        return ScannerResult(
            scanner_id=self.scanner_id,
            scanner_version=self.version,
            category=self.category,
            status=ScannerStatus.partial,
            rule_results=results,
            coverage=session.coverage(
                excluded_files=excluded,
                engine_status=EngineStatus.DEGRADED,
            ),
            diagnostics=tuple(diagnostics),
            duration_ms=(time.monotonic() - started) * 1000,
        )


@dataclass(frozen=True, slots=True)
class _Bundle:
    manifests: tuple[ParsedManifest, ...]
    scripts: ScriptInventory
    command_hits: tuple[CommandHit, ...]
    command_surfaces: int
    dependency_hits: tuple[DependencyHit, ...]
    api_hits: tuple[ApiHit, ...]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _manifest_kind(name: str):
    return classify_manifest(name)


def _abort_message(error: Exception) -> str:
    if isinstance(error, ScanCancelledError):
        return f"Scan was cancelled ({error or 'no reason given'})"
    return f"Scan deadline exceeded ({error})"


def _rule_enabled(context: ScanContext, rule_id: str) -> bool:
    config = context.rule_config
    if config.enabled_rules is not None and rule_id not in config.enabled_rules:
        return False
    return rule_id not in config.disabled_rules


def _has_container(entries: tuple[FileEntry, ...]) -> bool:
    for entry in entries:
        marker = _manifest_kind(basename(entry.path))
        if marker is not None and marker.kind in {
            ManifestKind.DOCKERFILE,
            ManifestKind.COMPOSE,
        }:
            return True
    return False


def _has_file(entries: tuple[FileEntry, ...], name: str) -> bool:
    return any(basename(entry.path).lower() == name for entry in entries)


__all__ = ["SCANNER_ID", "SCANNER_VERSION", "PlatformScanner"]
