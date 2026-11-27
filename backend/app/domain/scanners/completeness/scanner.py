"""Engineering completeness scanner (CMP-001 … CMP-006).

Rules are evaluated against ``ScanContext.technology`` (never against the
GitHub ``primary_language`` field) and every read goes through a ``ReadSession``
so coverage stays explainable.

Status semantics used here:

* ``NOT_APPLICABLE`` — the rule cannot be meaningful for this repository shape
  (documentation-only, library without a startup procedure, no environment
  dependency, …). It is never used to hide a failed read.
* ``NOT_EVALUATED`` — the rule should apply, but the evidence could not be
  read/parsed. Coverage becomes incomplete, which is the contract's intent.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Sequence
from typing import Final

from app.domain.enums import (
    Confidence,
    DiagnosticLevel,
    Ecosystem,
    EngineStatus,
    ProjectKind,
    RiskCategory,
    RuleStatus,
    ScannerStatus,
)
from app.domain.models.scanning import (
    Diagnostic,
    ScanCancelledError,
    ScanContext,
    ScanDeadlineExceededError,
    ScannerResult,
)
from app.domain.models.snapshot import FileEntry
from app.domain.models.technology import DetectedProject, TechnologyProfile
from app.domain.scanners.technology.detector import DefaultTechnologyDetector
from app.domain.scanners.technology.manifests import ParsedManifest, parse_manifest
from app.domain.scanners.technology.markers import (
    CONTAINER_MANIFEST_KINDS,
    ECOSYSTEM_BY_LANGUAGE,
    NON_DEPENDENCY_MANIFEST_KINDS,
    classify_manifest,
    is_readme_name,
)
from app.domain.scanners.technology.support import (
    ReadSession,
    RuleDefinition,
    RuleOutcome,
    basename,
    extension,
    is_ignored_path,
    join_path,
    make_diagnostic,
    make_evidence,
    make_finding,
    make_rule_result,
    normalize_path,
    parent_dir,
)

from .environment import detect_environment_requirements
from .readme import ReadmeSignals, analyse_readme, find_readme
from .rules import (
    ALL_COMPLETENESS_RULES,
    CMP_001_MISSING_README,
    CMP_002_MISSING_INSTALL_DOCS,
    CMP_003_MISSING_RUN_DOCS,
    CMP_004_MISSING_MANIFEST,
    CMP_005_MISSING_ENTRYPOINT,
    CMP_006_MISSING_ENVIRONMENT_DOCS,
)

SCANNER_ID: Final[str] = "completeness"
SCANNER_VERSION: Final[str] = "1.0.0"

_MAX_PLANNED_FILES: Final[int] = 250

_ECOSYSTEM_LABELS: Final[dict[Ecosystem, str]] = {
    Ecosystem.PYTHON: "Python",
    Ecosystem.NODE: "Node.js",
    Ecosystem.JAVA: "Java",
    Ecosystem.GO: "Go",
    Ecosystem.RUST: "Rust",
    Ecosystem.DOTNET: ".NET",
    Ecosystem.PHP: "PHP",
    Ecosystem.RUBY: "Ruby",
    Ecosystem.OTHER: "other",
}

_EXPECTED_MANIFEST: Final[dict[Ecosystem, str]] = {
    Ecosystem.PYTHON: "requirements.txt",
    Ecosystem.NODE: "package.json",
    Ecosystem.JAVA: "pom.xml",
    Ecosystem.GO: "go.mod",
    Ecosystem.RUST: "Cargo.toml",
    Ecosystem.DOTNET: "project.csproj",
    Ecosystem.PHP: "composer.json",
    Ecosystem.RUBY: "Gemfile",
    Ecosystem.OTHER: "manifest",
}

_CONFIG_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".cfg",
        ".cs",
        ".go",
        ".ini",
        ".java",
        ".js",
        ".json",
        ".kt",
        ".mjs",
        ".php",
        ".py",
        ".rb",
        ".rs",
        ".toml",
        ".ts",
        ".yaml",
        ".yml",
    }
)

_CONFIG_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"(^|[/_.-])(config|configuration|settings?|env|environment|application|app|main|index"
    r"|server|bootstrap)([/_.-]|$)",
    re.IGNORECASE,
)

_MAKE_RUN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(run|start|dev|serve|start-dev|dev-server)\s*:", re.MULTILINE
)

_APPLICATION_KINDS: Final[frozenset[ProjectKind]] = frozenset(
    {ProjectKind.APPLICATION, ProjectKind.SERVICE}
)


class CompletenessScanner:
    """Synchronous ``Scanner`` implementation for the COMPLETENESS dimension."""

    scanner_id = SCANNER_ID
    category = RiskCategory.COMPLETENESS
    version = SCANNER_VERSION

    def __init__(
        self,
        *,
        max_manifests: int = 80,
        max_config_files: int = 80,
        fallback_detection: bool = True,
    ) -> None:
        self._max_manifests = max(1, max_manifests)
        self._max_config_files = max(0, max_config_files)
        self._fallback_detection = fallback_detection

    # -- Scanner port ------------------------------------------------------
    def scan(self, context: ScanContext) -> ScannerResult:
        started = time.monotonic()
        diagnostics = []
        entries = tuple(
            entry for entry in context.inventory.files if not is_ignored_path(entry.path)
        )
        excluded = sum(1 for entry in entries if not entry.eligible)
        session = ReadSession(context.reader, planned=self._plan(entries, context))
        profile = self._resolve_profile(context, session, diagnostics)
        run = _Run(
            context=context,
            entries=entries,
            session=session,
            profile=profile,
            diagnostics=diagnostics,
            max_manifests=self._max_manifests,
            max_config_files=self._max_config_files,
        )

        rule_results = []
        findings = []
        engine_status = EngineStatus.OK
        aborted_reason: str | None = None

        for definition in ALL_COMPLETENESS_RULES:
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
                        f"{aborted_reason}; remaining completeness rules were not evaluated.",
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
                outcome = run.evaluate(definition)
            except (ScanCancelledError, ScanDeadlineExceededError) as error:
                aborted_reason = _abort_message(error)
                session.abandon_remaining("DEADLINE_EXCEEDED")
                diagnostics.append(
                    make_diagnostic(
                        DiagnosticLevel.WARNING,
                        "BE03-BUDGET-EXHAUSTED",
                        aborted_reason,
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
            except Exception as error:
                engine_status = EngineStatus.DEGRADED
                diagnostics.append(
                    make_diagnostic(
                        DiagnosticLevel.ERROR,
                        "BE03-COMPLETENESS-RULE-FAILED",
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
            coverage=session.coverage(
                excluded_files=excluded,
                engine_status=engine_status,
            ),
            diagnostics=tuple(diagnostics),
            duration_ms=(time.monotonic() - started) * 1000,
        )

    # -- planning ----------------------------------------------------------
    def _plan(self, entries: Sequence[FileEntry], context: ScanContext) -> tuple[str, ...]:
        """Files this scanner *intends* to read (coverage accounting).

        Only unconditional readers are pre-planned: the README rules (CMP-001…
        CMP-003) and CMP-006, which loads every manifest and configuration
        candidate. Conditional reads (Dockerfile for CMP-005) join the plan when
        they actually happen.
        """
        readme_rules = any(
            _rule_enabled(context, definition.rule_id)
            for definition in (
                CMP_001_MISSING_README,
                CMP_002_MISSING_INSTALL_DOCS,
                CMP_003_MISSING_RUN_DOCS,
            )
        )
        environment_rule = _rule_enabled(context, CMP_006_MISSING_ENVIRONMENT_DOCS.rule_id)
        planned: list[str] = []
        for entry in entries:
            name = basename(entry.path).lower()
            if readme_rules and is_readme_name(name):
                planned.append(entry.path)
            if environment_rule and classify_manifest(name) is not None:
                planned.append(entry.path)
        if environment_rule:
            planned.extend(_config_candidates(entries, self._max_config_files))
        return tuple(dict.fromkeys(planned))[:_MAX_PLANNED_FILES]

    def _resolve_profile(
        self,
        context: ScanContext,
        session: ReadSession,
        diagnostics: list[Diagnostic],
    ) -> TechnologyProfile:
        profile = context.technology
        if profile.projects or profile.is_documentation_only or not self._fallback_detection:
            return profile
        diagnostics.append(
            make_diagnostic(
                DiagnosticLevel.INFO,
                "BE03-TECHNOLOGY-FALLBACK",
                "ScanContext carried an empty technology profile; detecting technology locally.",
            )
        )
        try:
            return DefaultTechnologyDetector().detect(context.inventory, session.as_reader())
        except Exception as error:
            diagnostics.append(
                make_diagnostic(
                    DiagnosticLevel.WARNING,
                    "BE03-TECHNOLOGY-FALLBACK-FAILED",
                    f"local technology detection failed: {type(error).__name__}",
                )
            )
            return profile


class _Run:
    """One scanner invocation: caches README/manifest/config evidence."""

    def __init__(
        self,
        *,
        context: ScanContext,
        entries: Sequence[FileEntry],
        session: ReadSession,
        profile: TechnologyProfile,
        diagnostics: list[Diagnostic],
        max_manifests: int,
        max_config_files: int,
    ) -> None:
        self.context = context
        self.category = RiskCategory.COMPLETENESS
        self._entries = entries
        self._session = session
        self._profile = profile
        self._diagnostics = diagnostics
        self._max_manifests = max_manifests
        self._max_config_files = max_config_files
        self._readme_loaded = False
        self._readme_path: str | None = None
        self._readme_state = "unknown"
        self._readme: ReadmeSignals | None = None
        self._manifests_loaded = False
        self._manifests: tuple[ParsedManifest, ...] = ()
        self._configs_loaded = False
        self._config_texts: dict[str, str] = {}

    # -- rule dispatch -----------------------------------------------------
    def evaluate(self, definition: RuleDefinition) -> RuleOutcome:
        if definition.rule_id == CMP_001_MISSING_README.rule_id:
            return self._readme_presence()
        if definition.rule_id == CMP_002_MISSING_INSTALL_DOCS.rule_id:
            return self._install_docs()
        if definition.rule_id == CMP_003_MISSING_RUN_DOCS.rule_id:
            return self._run_docs()
        if definition.rule_id == CMP_004_MISSING_MANIFEST.rule_id:
            return self._dependency_manifests()
        if definition.rule_id == CMP_005_MISSING_ENTRYPOINT.rule_id:
            return self._startup_entry()
        if definition.rule_id == CMP_006_MISSING_ENVIRONMENT_DOCS.rule_id:
            return self._environment_docs()
        raise ValueError(f"unsupported completeness rule: {definition.rule_id}")

    # -- CMP-001 -----------------------------------------------------------
    def _readme_presence(self) -> RuleOutcome:
        definition = CMP_001_MISSING_README
        self._load_readme()
        if self._readme_state in {"ok", "unreadable"}:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                f"README found at {self._readme_path}.",
            )
        finding = make_finding(
            definition=definition,
            category=self.category,
            description=(
                "No README.md, README.rst, README.txt, README or localised README.* file exists "
                "at the repository root, so a newcomer has no entry documentation."
            ),
            evidence=[make_evidence(None)],
            anchor_path="README.md",
            identity_key="cmp-001:repository-root",
        )
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            "README file is missing at the repository root.",
            [finding],
        )

    # -- CMP-002 -----------------------------------------------------------
    def _install_docs(self) -> RuleOutcome:
        definition = CMP_002_MISSING_INSTALL_DOCS
        gate = self._readme_gate(definition)
        if gate is not None:
            return gate
        signals = self._readme
        assert signals is not None  # narrowed by _readme_gate
        if signals.has_install_instructions:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                f"Installation/dependency instructions found at {signals.path}:{signals.install_line}.",
            )
        confidence = Confidence.HIGH if signals.line_count >= 8 else Confidence.MEDIUM
        finding = make_finding(
            definition=definition,
            category=self.category,
            description=(
                "The README does not document how to install dependencies or prepare the "
                "environment. No installation/setup/安装 section and no package-manager "
                "command (pip, npm, mvn, gradle, go, cargo, dotnet, composer, docker) was found."
            ),
            evidence=[
                make_evidence(
                    signals.path,
                    line=signals.first_line,
                    snippet=signals.first_snippet,
                )
            ],
            anchor_path=signals.path,
            identity_key="cmp-002:install",
            confidence=confidence,
        )
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            "The README contains no installation or dependency instructions.",
            [finding],
        )

    # -- CMP-003 -----------------------------------------------------------
    def _run_docs(self) -> RuleOutcome:
        definition = CMP_003_MISSING_RUN_DOCS
        if self._profile.is_documentation_only:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "Documentation-only repository: there is no startup procedure to document.",
            )
        if self._profile.is_library_only:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "Library-only repository: there is no startup procedure to document.",
            )
        gate = self._readme_gate(definition)
        if gate is not None:
            return gate
        signals = self._readme
        assert signals is not None  # narrowed by _readme_gate
        if signals.has_run_instructions:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                f"Run instructions found at {signals.path}:{signals.run_line}.",
            )
        confidence = Confidence.HIGH if signals.line_count >= 8 else Confidence.MEDIUM
        finding = make_finding(
            definition=definition,
            category=self.category,
            description=(
                "The README does not document how to run the project. No usage/run/启动/运行 "
                "section with content and no run command (npm start, python main.py, "
                "uvicorn, go run, cargo run, dotnet run, docker compose up, …) was found."
            ),
            evidence=[
                make_evidence(
                    signals.path,
                    line=signals.first_line,
                    snippet=signals.first_snippet,
                )
            ],
            anchor_path=signals.path,
            identity_key="cmp-003:run",
            confidence=confidence,
        )
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            "The README contains no instructions on how to run the project.",
            [finding],
        )

    # -- CMP-004 -----------------------------------------------------------
    def _dependency_manifests(self) -> RuleOutcome:
        definition = CMP_004_MISSING_MANIFEST
        projects = [project for project in self._profile.projects if _ecosystems(project)]
        if not projects:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "No detected ecosystem requires a dependency manifest.",
            )

        missing: list[tuple[DetectedProject, tuple[Ecosystem, ...]]] = []
        unevaluable: list[tuple[DetectedProject, tuple[str, ...]]] = []
        for project in projects:
            ecosystems = _ecosystems(project)
            relevant = [
                manifest
                for manifest in project.manifests
                if manifest.kind not in NON_DEPENDENCY_MANIFEST_KINDS
                and manifest.ecosystem in ecosystems
            ]
            if any(manifest.parsed for manifest in relevant):
                continue
            if relevant:
                unevaluable.append((project, tuple(manifest.path for manifest in relevant)))
            else:
                missing.append((project, tuple(sorted(ecosystems))))

        if missing:
            findings = []
            for project, ecosystems in missing:
                primary = sorted(ecosystems)[0]
                expected = join_path(project.root_path, _EXPECTED_MANIFEST[primary])
                labels = ", ".join(_ECOSYSTEM_LABELS[ecosystem] for ecosystem in ecosystems)
                findings.append(
                    make_finding(
                        definition=definition,
                        category=self.category,
                        description=(
                            f"Project '{project.name}' (root '{project.root_path or '.'}') is "
                            f"written in {labels} but no dependency manifest of that ecosystem "
                            f"exists (expected something like '{expected}')."
                        ),
                        evidence=[make_evidence(None)],
                        anchor_path=expected,
                        identity_key=f"cmp-004:{project.root_path}",
                    )
                )
            return RuleOutcome(
                definition,
                RuleStatus.FAIL,
                f"{len(missing)} project(s) have no dependency manifest for their ecosystem.",
                findings,
            )

        if unevaluable:
            paths = ", ".join(path for _, items in unevaluable for path in items)
            return RuleOutcome(
                definition,
                RuleStatus.NOT_EVALUATED,
                f"Dependency manifest(s) exist but could not be parsed: {paths}.",
            )

        return RuleOutcome(
            definition,
            RuleStatus.PASS,
            f"Every project declares its dependencies ({len(projects)} project(s) checked).",
        )

    # -- CMP-005 -----------------------------------------------------------
    def _startup_entry(self) -> RuleOutcome:
        definition = CMP_005_MISSING_ENTRYPOINT
        projects = [
            project for project in self._profile.projects if project.kind in _APPLICATION_KINDS
        ]
        if not projects:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "No application or service project requires a startup entry.",
            )

        missing: list[DetectedProject] = []
        for project in projects:
            if project.entrypoints:
                continue
            if self._container_entry(project):
                continue
            missing.append(project)

        if not missing:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                f"Startup entry evidence found for {len(projects)} project(s).",
            )

        findings = [
            make_finding(
                definition=definition,
                category=self.category,
                description=(
                    f"Project '{project.name}' (root '{project.root_path or '.'}') is "
                    "application-shaped but no runnable entry was found: no start/dev script "
                    "in package.json, no main module, no Maven/Gradle run configuration, no Go "
                    "main package, no Rust binary, no .NET executable project, and no "
                    "Dockerfile CMD/ENTRYPOINT, compose service, Procfile or Makefile run target."
                ),
                evidence=[make_evidence(None)],
                anchor_path=project.root_path or ".",
                identity_key=f"cmp-005:{project.root_path}",
            )
            for project in missing
        ]
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            f"{len(missing)} application project(s) have no identifiable startup entry.",
            findings,
        )

    # -- CMP-006 -----------------------------------------------------------
    def _environment_docs(self) -> RuleOutcome:
        definition = CMP_006_MISSING_ENVIRONMENT_DOCS
        if self._profile.is_documentation_only:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "Documentation-only repository: no environment configuration is required.",
            )
        self._load_manifests()
        self._load_configs()
        self._load_readme()
        evidence = detect_environment_requirements(
            entries=self._entries,
            manifests=self._manifests,
            config_texts=self._config_texts,
            readme=self._readme,
        )
        if not evidence.required:
            if any(not manifest.parsed for manifest in self._manifests):
                return RuleOutcome(
                    definition,
                    RuleStatus.NOT_EVALUATED,
                    "A dependency manifest could not be parsed, so environment requirements "
                    "cannot be ruled out.",
                )
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "No environment variable or external configuration dependency was detected.",
            )
        if evidence.documented:
            return RuleOutcome(
                definition,
                RuleStatus.PASS,
                "Environment configuration is documented: " + "; ".join(evidence.reasons[:3]),
            )
        evidence_items = [make_evidence(path) for path in evidence.evidence_paths[:20]]
        if not evidence_items:
            evidence_items = [make_evidence(None)]
        anchor = evidence.evidence_paths[0] if evidence.evidence_paths else ""
        finding = make_finding(
            definition=definition,
            category=self.category,
            description=(
                "The project reads configuration from the environment or depends on external "
                "services, but no .env.example/.env.sample template and no Configuration/"
                "环境变量 section in the README documents the required variables. Signals: "
                + "; ".join(evidence.reasons[:5])
            ),
            evidence=evidence_items,
            anchor_path=anchor,
            identity_key="cmp-006:environment",
        )
        return RuleOutcome(
            definition,
            RuleStatus.FAIL,
            "Environment configuration is required but not documented.",
            [finding],
        )

    # -- shared helpers ----------------------------------------------------
    def _readme_gate(self, definition: RuleDefinition) -> RuleOutcome | None:
        """Return a non-PASS outcome when the README cannot be analysed."""
        if self._profile.is_documentation_only:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "Documentation-only repository: this documentation rule does not apply.",
            )
        self._load_readme()
        if self._readme_state == "missing":
            return RuleOutcome(
                definition,
                RuleStatus.NOT_APPLICABLE,
                "No README to analyse; the missing documentation itself is reported by CMP-001.",
            )
        if self._readme_state == "unreadable" or self._readme is None:
            return RuleOutcome(
                definition,
                RuleStatus.NOT_EVALUATED,
                "The README exists but its content could not be read.",
            )
        return None

    def _load_readme(self) -> None:
        if self._readme_loaded:
            return
        self._readme_loaded = True
        path = find_readme((entry.path for entry in self._entries), "")
        if path is None:
            self._readme_state = "missing"
            return
        self._readme_path = path
        result = self._session.read(path)
        if result.text is None:
            self._readme_state = "unreadable"
            self._diagnostics.append(
                make_diagnostic(
                    DiagnosticLevel.WARNING,
                    "BE03-README-UNREADABLE",
                    f"README {path} could not be read ({result.reason}); content rules are "
                    "reported as NOT_EVALUATED.",
                    path=path,
                )
            )
            return
        self._readme_state = "ok"
        self._readme = analyse_readme(path, result.text)

    def _load_manifests(self) -> None:
        if self._manifests_loaded:
            return
        self._manifests_loaded = True
        entries = sorted(
            (
                entry
                for entry in self._entries
                if classify_manifest(basename(entry.path)) is not None
            ),
            key=lambda item: item.path,
        )[: self._max_manifests]
        reader = self._session.as_reader()
        parsed = tuple(parse_manifest(entry, reader) for entry in entries)
        self._manifests = parsed
        for manifest in parsed:
            if manifest.parsed:
                continue
            self._diagnostics.append(
                make_diagnostic(
                    DiagnosticLevel.WARNING,
                    "BE03-MANIFEST-UNPARSABLE",
                    f"{manifest.path} could not be parsed: {manifest.manifest.parse_error}",
                    path=manifest.path,
                )
            )

    def _load_configs(self) -> None:
        if self._configs_loaded:
            return
        self._configs_loaded = True
        texts: dict[str, str] = {}
        for path in _config_candidates(self._entries, self._max_config_files):
            result = self._session.read(path)
            if result.text is not None:
                texts[path] = result.text
        self._config_texts = texts

    def _container_entry(self, project: DetectedProject) -> bool:
        root = project.root_path
        reader = self._session.as_reader()
        for entry in self._entries:
            if parent_dir(entry.path) != root:
                continue
            name = basename(entry.path).lower()
            if name == "procfile":
                return True
            marker = classify_manifest(name)
            if marker is not None and marker.kind in CONTAINER_MANIFEST_KINDS:
                parsed = parse_manifest(entry, reader)
                if parsed.parsed and parsed.declares_app_entry:
                    return True
            elif name in {"makefile", "gnumakefile"}:
                result = self._session.read(entry.path)
                if result.text is not None and _MAKE_RUN_RE.search(result.text):
                    return True
        return False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _abort_message(error: Exception) -> str:
    if isinstance(error, ScanCancelledError):
        return f"Scan was cancelled ({error or 'no reason given'})"
    return f"Scan deadline exceeded ({error})"


def _rule_enabled(context: ScanContext, rule_id: str) -> bool:
    config = context.rule_config
    if config.enabled_rules is not None and rule_id not in config.enabled_rules:
        return False
    return rule_id not in config.disabled_rules


def _ecosystems(project: DetectedProject) -> frozenset[Ecosystem]:
    return frozenset(
        ECOSYSTEM_BY_LANGUAGE[language]
        for language in project.languages
        if language in ECOSYSTEM_BY_LANGUAGE
    )


def _is_config_candidate(path: str) -> bool:
    if extension(path) not in _CONFIG_EXTENSIONS:
        return False
    return _CONFIG_NAME_RE.search(normalize_path(path)) is not None


def _config_candidates(entries: Iterable[FileEntry], limit: int) -> tuple[str, ...]:
    if limit <= 0:
        return ()
    candidates = sorted(
        entry.path for entry in entries if entry.eligible and _is_config_candidate(entry.path)
    )
    return tuple(candidates[:limit])


__all__ = ["SCANNER_ID", "SCANNER_VERSION", "CompletenessScanner"]
