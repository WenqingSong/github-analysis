"""Deterministic builders for contract tests and business-agent unit tests.

Every builder produces a *valid* object by construction; invalid-object tests
should mutate the dump and re-validate instead of abusing these helpers.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from app.core.versions import (
    AI_PROMPT_VERSION,
    ENGINE_VERSION,
    RULE_VERSION,
    SCAN_POLICY_VERSION,
    SCHEMA_VERSION,
    SCORING_VERSION,
)
from app.domain.enums import (
    AIMode,
    AIStatus,
    Confidence,
    CoverageStatus,
    Ecosystem,
    EngineStatus,
    ExcludedReason,
    FindingSource,
    ManifestKind,
    ProjectKind,
    RepositoryProviderName,
    RiskCategory,
    RuleStatus,
    ScanStatus,
    Severity,
    TechnologyKind,
)
from app.domain.models.ai import (
    AIAdvice,
    LLMRequest,
    LLMResponse,
    RecommendedEnvironment,
    RemediationItem,
)
from app.domain.models.common import Page
from app.domain.models.report import Report, ReportSummary
from app.domain.models.repository import (
    CommitInfo,
    Repository,
    RepositoryMetadata,
    RepositoryRef,
)
from app.domain.models.risk import Evidence, Finding, RiskSummary
from app.domain.models.scanning import (
    CancellationToken,
    CoverageContribution,
    Diagnostic,
    RuleConfig,
    RuleResult,
    ScanContext,
    ScannerResult,
    ScanPolicy,
    compute_scan_config_hash,
)
from app.domain.models.scoring import DeductionDetail, DimensionScore, ReadinessScore, ScanCoverage
from app.domain.models.snapshot import FileEntry, FileInventory, RepositorySnapshot
from app.domain.models.task import ScanTask
from app.domain.models.technology import (
    DependencyManifest,
    DetectedProject,
    Technology,
    TechnologyProfile,
)
from app.domain.rules.canonical import build_fingerprint, normalized_evidence_identity
from app.domain.scoring.constants import CATEGORY_WEIGHTS, readiness_level_for
from app.domain.scoring.deduction import (
    effective_weights,
    finalize_score,
    single_deduction,
    weighted_raw_score,
)

UTC = timezone.utc
FIXED_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
COMMIT_SHA = "0123456789abcdef0123456789abcdef01234567"
SECONDARY_SHA = "fedcba9876543210fedcba9876543210fedcba98"


def _stable_uuid(name: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"https://repolens.local/{name}")


# ---------------------------------------------------------------------------
# Repository
# ---------------------------------------------------------------------------
def make_repository_ref(
    owner: str = "acme",
    name: str = "demo-service",
    *,
    provider: RepositoryProviderName = RepositoryProviderName.GITHUB,
) -> RepositoryRef:
    return RepositoryRef(
        provider=provider,
        owner=owner,
        name=name,
        canonical_url=f"https://github.com/{owner.lower()}/{name.lower()}",
    )


def make_metadata(
    *,
    ref: RepositoryRef | None = None,
    default_branch: str = "main",
    is_private: bool = False,
    fetched_at: datetime = FIXED_TIME,
) -> RepositoryMetadata:
    repository_ref = ref or make_repository_ref()
    return RepositoryMetadata(
        provider=repository_ref.provider,
        provider_repository_id=424242,
        owner=repository_ref.owner,
        name=repository_ref.name,
        full_name=f"{repository_ref.owner}/{repository_ref.name}",
        default_branch=default_branch,
        description="Fixture repository",
        is_private=is_private,
        is_archived=False,
        is_fork=False,
        primary_language="Python",
        license_spdx_id="MIT",
        stars=7,
        size_kb=128,
        html_url=repository_ref.canonical_url,
        fetched_at=fetched_at,
    )


def make_repository(
    *,
    repository_id: uuid.UUID | None = None,
    ref: RepositoryRef | None = None,
    created_at: datetime = FIXED_TIME,
) -> Repository:
    repository_ref = ref or make_repository_ref()
    return Repository(
        id=repository_id or _stable_uuid("repository"),
        provider=repository_ref.provider,
        provider_repository_id=424242,
        owner=repository_ref.owner,
        name=repository_ref.name,
        full_name=f"{repository_ref.owner}/{repository_ref.name}",
        default_branch="main",
        created_at=created_at,
        updated_at=created_at,
        last_scanned_at=None,
    )


def make_commit(
    *,
    sha: str = COMMIT_SHA,
    branch: str | None = "main",
    committed_at: datetime = FIXED_TIME,
    message: str = "Initial commit",
) -> CommitInfo:
    return CommitInfo(
        sha=sha,
        branch=branch,
        committed_at=committed_at,
        message=message,
        author_name="Fixture Author",
    )


# ---------------------------------------------------------------------------
# Snapshot / inventory
# ---------------------------------------------------------------------------
def make_file_entry(
    path: str = "README.md",
    *,
    size_bytes: int = 120,
    extension: str | None = None,
    is_text: bool = True,
    encoding: str | None = "utf-8",
    line_count: int | None = 5,
    content_hash: str | None = None,
    eligible: bool = True,
    excluded_reason=None,
    truncated: bool = False,
    read_error: str | None = None,
) -> FileEntry:
    if extension is None:
        suffix = path.rsplit("/", 1)[-1]
        extension = f".{suffix.rsplit('.', 1)[-1].lower()}" if "." in suffix else ""
    return FileEntry(
        path=path,
        size_bytes=size_bytes,
        extension=extension,
        is_text=is_text,
        encoding=encoding if is_text else None,
        line_count=line_count if is_text else None,
        content_hash=content_hash,
        eligible=eligible,
        excluded_reason=excluded_reason,
        truncated=truncated,
        read_error=read_error,
    )


def make_inventory(
    files: Sequence[FileEntry] | None = None,
    *,
    commit_sha: str = COMMIT_SHA,
    root_prefix: str = "demo-service-0123456/",
    built_at: datetime = FIXED_TIME,
) -> FileInventory:
    entries = tuple(
        files
        if files is not None
        else (
            make_file_entry("README.md", size_bytes=800, line_count=20),
            make_file_entry("requirements.txt", size_bytes=64, line_count=3),
            make_file_entry("app/main.py", size_bytes=1024, line_count=40),
            make_file_entry(
                "assets/logo.png",
                size_bytes=2048,
                extension=".png",
                is_text=False,
                eligible=False,
                excluded_reason=ExcludedReason.BINARY,
            ),
        )
    )
    return FileInventory.build(
        commit_sha=commit_sha,
        files=entries,
        built_at=built_at,
        root_prefix=root_prefix,
    )


def make_snapshot(
    *,
    ref: RepositoryRef | None = None,
    commit: CommitInfo | None = None,
    snapshot_ref: str = "snapshots/fixture",
    file_count: int = 4,
) -> RepositorySnapshot:
    repository_ref = ref or make_repository_ref()
    return RepositorySnapshot(
        snapshot_id=_stable_uuid("snapshot"),
        repository=repository_ref,
        commit=commit or make_commit(),
        snapshot_ref=snapshot_ref,
        root_prefix="demo-service-0123456/",
        archive_size_bytes=4096,
        extracted_size_bytes=16384,
        file_count=file_count,
        fetched_at=FIXED_TIME,
        expires_at=FIXED_TIME + timedelta(hours=1),
    )


# ---------------------------------------------------------------------------
# Technology
# ---------------------------------------------------------------------------
def make_technology(
    name: str = "Python", kind: TechnologyKind = TechnologyKind.LANGUAGE
) -> Technology:
    return Technology(name=name, kind=kind, version="3.12", evidence_paths=("requirements.txt",))


def make_manifest(path: str = "requirements.txt") -> DependencyManifest:
    return DependencyManifest(
        path=path,
        ecosystem=Ecosystem.PYTHON,
        kind=ManifestKind.REQUIREMENTS,
        parsed=True,
        dependency_count=3,
    )


def make_project(
    name: str = "demo-service",
    *,
    root_path: str = "",
    kind: ProjectKind = ProjectKind.APPLICATION,
    languages: tuple[str, ...] = ("Python",),
) -> DetectedProject:
    return DetectedProject(
        name=name,
        root_path=root_path,
        kind=kind,
        languages=languages,
        technologies=(make_technology(),),
        manifests=(make_manifest(),),
        entrypoints=("app/main.py",),
    )


def make_technology_profile(
    projects: Sequence[DetectedProject] | None = None,
    *,
    is_monorepo: bool = False,
    is_multi_language: bool = False,
    is_documentation_only: bool = False,
    is_library_only: bool = False,
) -> TechnologyProfile:
    detected = tuple(projects if projects is not None else (make_project(),))
    return TechnologyProfile(
        projects=detected,
        primary_language="Python",
        is_monorepo=is_monorepo,
        is_multi_language=is_multi_language,
        is_documentation_only=is_documentation_only,
        is_library_only=is_library_only,
        has_known_technology=bool(detected) and not is_documentation_only,
        detected_at=FIXED_TIME,
    )


# ---------------------------------------------------------------------------
# Scan policy / context
# ---------------------------------------------------------------------------
def make_scan_policy(**overrides: object) -> ScanPolicy:
    defaults: dict[str, object] = {
        "version": SCAN_POLICY_VERSION,
        "max_archive_bytes": 100 * 1024 * 1024,
        "max_extracted_bytes": 500 * 1024 * 1024,
        "max_files": 20000,
        "max_file_bytes": 2 * 1024 * 1024,
        "max_text_bytes": 1024 * 1024,
        "timeout_seconds": 180,
        "max_concurrent": 3,
        "max_queued": 20,
        "excluded_patterns": ("node_modules/", ".git/"),
    }
    defaults.update(overrides)
    return ScanPolicy(**defaults)  # type: ignore[arg-type]


def make_rule_config(
    *,
    ruleset_version: str = RULE_VERSION,
    enabled_rules: tuple[str, ...] | None = None,
    disabled_rules: tuple[str, ...] = (),
) -> RuleConfig:
    return RuleConfig(
        ruleset_version=ruleset_version,
        enabled_rules=enabled_rules,
        disabled_rules=disabled_rules,
    )


def make_scan_context(
    *,
    reader=None,
    inventory: FileInventory | None = None,
    policy: ScanPolicy | None = None,
    rule_config: RuleConfig | None = None,
    technology: TechnologyProfile | None = None,
    task_id: uuid.UUID | None = None,
    deadline_seconds: float = 60.0,
    cancellation: CancellationToken | None = None,
) -> ScanContext:
    from tests.fakes.fakes import InMemoryFileReader

    resolved_policy = policy or make_scan_policy()
    resolved_rules = rule_config or make_rule_config()
    resolved_inventory = inventory or make_inventory()
    file_reader = reader or InMemoryFileReader(
        {
            "README.md": "# Demo\n\nFixture repository.\n",
            "requirements.txt": "fastapi==0.115.0\npydantic==2.9.0\n",
            "app/main.py": "print('hello')\n",
        }
    )
    return ScanContext(
        task_id=task_id or _stable_uuid("scan-task"),
        repository=make_repository_ref(),
        metadata=make_metadata(),
        commit=make_commit(),
        snapshot=make_snapshot(file_count=resolved_inventory.total_files),
        inventory=resolved_inventory,
        reader=file_reader,
        technology=technology or make_technology_profile(),
        policy=resolved_policy,
        rule_config=resolved_rules,
        scanner_config_hash=compute_scan_config_hash(resolved_policy, resolved_rules),
        deadline_monotonic=time.monotonic() + deadline_seconds,
        cancellation=cancellation or CancellationToken(),
    )


# ---------------------------------------------------------------------------
# Risk
# ---------------------------------------------------------------------------
def make_evidence(
    file_path: str | None = "README.md",
    *,
    start_line: int | None = 1,
    end_line: int | None = None,
    snippet: str | None = None,
    evidence_hash: str | None = None,
) -> Evidence:
    resolved_end = end_line
    if start_line is not None and resolved_end is None:
        resolved_end = start_line
    if start_line is not None and snippet is None:
        snippet = "fixture snippet"
    return Evidence(
        file_path=file_path,
        start_line=start_line,
        end_line=resolved_end if start_line is not None else None,
        snippet=snippet,
        evidence_hash=evidence_hash,
    )


def make_finding(
    *,
    rule_id: str = "COMP-README-001",
    category: RiskCategory = RiskCategory.COMPLETENESS,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    title: str = "README is missing",
    description: str = "The repository has no README file.",
    path: str | None = "README.md",
    evidence_hash: str | None = None,
    fingerprint: str | None = None,
    occurrence_count: int = 1,
    sources: tuple[FindingSource, ...] = (FindingSource.BUILTIN_RULE,),
    finding_id: uuid.UUID | None = None,
    evidence: Sequence[Evidence] | None = None,
) -> Finding:
    identity = normalized_evidence_identity(
        evidence_hash=evidence_hash,
        normalized_snippet=title if evidence_hash is None else None,
        path=path,
    )
    resolved_fingerprint = fingerprint or build_fingerprint(
        category=category,
        rule_family=rule_id,
        path=path,
        evidence_identity=identity,
    )
    resolved_evidence = (
        tuple(evidence)
        if evidence is not None
        else (make_evidence(path, evidence_hash=evidence_hash),)
    )
    return Finding(
        id=finding_id
        or _stable_uuid(
            f"finding/{resolved_fingerprint}/{severity.value}/{confidence.value}/{occurrence_count}"
        ),
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        title=title,
        description=description,
        evidence=resolved_evidence,
        remediation="Add a README with setup instructions.",
        fingerprint=resolved_fingerprint,
        occurrence_count=occurrence_count,
        sources=sources,
    )


def make_rule_result(
    *,
    rule_id: str = "COMP-README-001",
    category: RiskCategory = RiskCategory.COMPLETENESS,
    status: RuleStatus = RuleStatus.FAIL,
    severity: Severity | None = Severity.HIGH,
    confidence: Confidence | None = Confidence.HIGH,
    message: str = "README missing",
    evidence_count: int = 1,
) -> RuleResult:
    return RuleResult(
        rule_id=rule_id,
        category=category,
        status=status,
        severity=severity if status is RuleStatus.FAIL else None,
        confidence=confidence if status is RuleStatus.FAIL else None,
        message=message,
        evidence_count=evidence_count if status is RuleStatus.FAIL else 0,
    )


def make_coverage_contribution(
    *,
    files_considered: int = 3,
    files_scanned: int = 3,
    files_unscanned: int = 0,
    excluded: int = 0,
    engine_statuses: dict[str, EngineStatus] | None = None,
) -> CoverageContribution:
    return CoverageContribution(
        files_considered=files_considered,
        files_scanned=files_scanned,
        files_excluded=excluded,
        files_unscanned=files_unscanned,
        skipped_reasons={},
        limitations=(),
        engine_statuses=engine_statuses or {"builtin": EngineStatus.OK},
    )


def make_scanner_result(
    *,
    scanner_id: str = "completeness",
    category: RiskCategory = RiskCategory.COMPLETENESS,
    findings: Sequence[Finding] | None = None,
    rule_results: Sequence[RuleResult] | None = None,
    coverage: CoverageContribution | None = None,
    status=None,
) -> ScannerResult:
    from app.domain.enums import ScannerStatus

    return ScannerResult(
        scanner_id=scanner_id,
        scanner_version="1.0.0",
        category=category,
        status=status or ScannerStatus.success,
        findings=tuple(findings if findings is not None else ()),
        rule_results=tuple(rule_results if rule_results is not None else ()),
        coverage=coverage or make_coverage_contribution(),
        diagnostics=(Diagnostic(code="fixture", message="fixture diagnostic"),),
        duration_ms=12.5,
    )


# ---------------------------------------------------------------------------
# Coverage / score
# ---------------------------------------------------------------------------
def make_coverage(
    *,
    total_files: int = 10,
    excluded_files: int = 2,
    unscanned_files: int = 0,
    engine_statuses: dict[str, EngineStatus] | None = None,
    limitations: tuple[str, ...] = (),
    skipped_reasons: dict[str, int] | None = None,
) -> ScanCoverage:
    eligible = total_files - excluded_files
    scanned = eligible - unscanned_files
    if eligible < 0 or scanned < 0:
        raise ValueError("inconsistent coverage fixture")
    status = (
        CoverageStatus.COMPLETE
        if unscanned_files == 0
        and (
            engine_statuses is None
            or all(value is EngineStatus.OK for value in engine_statuses.values())
        )
        else CoverageStatus.PARTIAL
    )
    ratio = Decimal(scanned) / Decimal(eligible) if eligible else Decimal("0")
    return ScanCoverage(
        status=status,
        total_files=total_files,
        eligible_files=eligible,
        scanned_files=scanned,
        excluded_files=excluded_files,
        unscanned_files=unscanned_files,
        coverage_ratio=ratio.quantize(Decimal("0.0001")),
        skipped_reasons=skipped_reasons or {},
        limitations=limitations,
        engine_statuses=engine_statuses or {"builtin": EngineStatus.OK},
    )


def make_dimension(
    category: RiskCategory,
    *,
    score: Decimal = Decimal("100"),
    effective_weight: Decimal | None = None,
) -> DimensionScore:
    deduction = Decimal("100") - Decimal(score)
    return DimensionScore(
        category=category,
        applicable=True,
        weight=CATEGORY_WEIGHTS[category],
        effective_weight=effective_weight
        if effective_weight is not None
        else CATEGORY_WEIGHTS[category],
        deduction=deduction,
        score=Decimal(score),
    )


def make_score(
    *,
    score: int = 92,
    provisional: bool = False,
    security_gate: bool = False,
    applicable: tuple[RiskCategory, ...] | None = None,
    deductions: Sequence[DeductionDetail] = (),
) -> ReadinessScore:
    categories = tuple(RiskCategory) if applicable is None else tuple(applicable)
    weights = effective_weights({category: category in categories for category in RiskCategory})
    dimensions = tuple(
        DimensionScore(
            category=category,
            applicable=category in categories,
            weight=CATEGORY_WEIGHTS[category],
            effective_weight=weights[category],
            deduction=Decimal("0")
            if category not in categories
            else Decimal("100") - Decimal(score),
            score=None if category not in categories else Decimal(score),
        )
        for category in RiskCategory
    )
    if provisional or not categories:
        return ReadinessScore(
            raw_score=None,
            final_score=None,
            readiness_level=readiness_level_for(None),
            dimensions=dimensions,
            deductions=tuple(deductions),
            provisional=True,
        )

    raw = weighted_raw_score(dimensions)
    final = finalize_score(raw, security_gate=security_gate)
    return ReadinessScore(
        raw_score=raw,
        final_score=final,
        readiness_level=readiness_level_for(final),
        dimensions=dimensions,
        deductions=tuple(deductions),
        security_gate_triggered=security_gate,
        security_gate_reason="HIGH-confidence CRITICAL security finding" if security_gate else None,
        provisional=False,
    )


def make_deduction_detail(
    *,
    rule_id: str = "SEC-001",
    rule_family: str | None = None,
    category: RiskCategory = RiskCategory.SECURITY,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    unit: Decimal | None = None,
    occurrences: int = 1,
    finding_ids: Sequence[uuid.UUID] = (),
) -> DeductionDetail:
    unit_value = unit if unit is not None else single_deduction(severity, confidence)
    raw = (unit_value * occurrences).quantize(Decimal("0.01"))
    applied = min(raw, Decimal("2") * unit_value).quantize(Decimal("0.01"))
    return DeductionDetail(
        rule_id=rule_id,
        rule_family=rule_family or rule_id.lower(),
        category=category,
        severity=severity,
        confidence=confidence,
        occurrence_count=occurrences,
        unit_deduction=unit_value,
        raw_deduction=raw,
        applied_deduction=applied,
        capped=applied < raw,
        finding_ids=tuple(finding_ids),
    )


# ---------------------------------------------------------------------------
# Report / task / AI
# ---------------------------------------------------------------------------
def summarize(findings: Iterable[Finding], deduplicated: int = 0) -> RiskSummary:
    items = tuple(findings)
    by_severity = dict.fromkeys(Severity, 0)
    by_category = dict.fromkeys(RiskCategory, 0)
    for finding in items:
        by_severity[finding.severity] += 1
        by_category[finding.category] += 1
    highest = next((severity for severity in Severity if by_severity[severity] > 0), None)
    return RiskSummary(
        total_findings=len(items),
        by_severity=by_severity,
        by_category=by_category,
        highest_severity=highest,
        critical_high_confidence_count=sum(
            1
            for finding in items
            if finding.severity is Severity.CRITICAL and finding.confidence is Confidence.HIGH
        ),
        deduplicated_count=deduplicated,
    )


def make_report(
    *,
    report_id: uuid.UUID | None = None,
    task_id: uuid.UUID | None = None,
    repository_id: uuid.UUID | None = None,
    findings: Sequence[Finding] | None = None,
    coverage: ScanCoverage | None = None,
    score: ReadinessScore | None = None,
    ai_status: AIStatus = AIStatus.NOT_REQUESTED,
    commit_sha: str = COMMIT_SHA,
) -> Report:
    resolved_findings = tuple(findings or ())
    resolved_coverage = coverage or make_coverage()
    if score is None:
        resolved_score = (
            make_score(score=92) if resolved_coverage.complete else make_score(provisional=True)
        )
    else:
        resolved_score = score
    return Report(
        id=report_id or _stable_uuid("report"),
        repository_id=repository_id or _stable_uuid("repository"),
        task_id=task_id or _stable_uuid("scan-task"),
        provider=RepositoryProviderName.GITHUB,
        provider_repository_id=424242,
        commit_sha=commit_sha,
        branch="main",
        schema_version=SCHEMA_VERSION,
        engine_version=ENGINE_VERSION,
        rule_version=RULE_VERSION,
        scoring_version=SCORING_VERSION,
        scan_policy_version=SCAN_POLICY_VERSION,
        scan_config_hash=compute_scan_config_hash(make_scan_policy(), make_rule_config()),
        technologies=(make_technology(),),
        projects=(make_project(),),
        coverage=resolved_coverage,
        score=resolved_score,
        risk_summary=summarize(resolved_findings),
        rule_results=(make_rule_result(),) if resolved_findings else (),
        findings=resolved_findings,
        ai_status=ai_status,
        created_at=FIXED_TIME,
    )


def make_report_summary(report: Report | None = None) -> ReportSummary:
    resolved = report or make_report()
    return ReportSummary(
        id=resolved.id,
        repository_id=resolved.repository_id,
        commit_sha=resolved.commit_sha,
        branch=resolved.branch,
        final_score=resolved.score.final_score,
        readiness_level=resolved.score.readiness_level,
        coverage_status=resolved.coverage.status,
        findings_total=resolved.risk_summary.total_findings,
        critical_count=resolved.risk_summary.by_severity[Severity.CRITICAL],
        high_count=resolved.risk_summary.by_severity[Severity.HIGH],
        ai_status=resolved.ai_status,
        cache_hit=False,
        created_at=resolved.created_at,
    )


def make_scan_task(
    *,
    task_id: uuid.UUID | None = None,
    repository_id: uuid.UUID | None = None,
    status: ScanStatus = ScanStatus.COMPLETED,
    report_id: uuid.UUID | None = None,
    progress: int | None = None,
    error_code: str | None = None,
    cache_hit: bool = False,
) -> ScanTask:
    resolved_task_id = task_id or _stable_uuid("scan-task")
    common = {
        "id": resolved_task_id,
        "repository_id": repository_id or _stable_uuid("repository"),
        "commit_sha": COMMIT_SHA if status is not ScanStatus.QUEUED else None,
        "status": status,
        "cache_hit": cache_hit,
        "created_at": FIXED_TIME,
    }
    if status is ScanStatus.QUEUED:
        return ScanTask(**common)
    started = FIXED_TIME + timedelta(seconds=1)
    if status in {ScanStatus.COMPLETED, ScanStatus.PARTIAL}:
        return ScanTask(
            **common,
            progress=progress if progress is not None else 100,
            report_id=report_id or _stable_uuid("report"),
            current_stage=status.value,
            started_at=started,
            finished_at=FIXED_TIME + timedelta(seconds=30),
        )
    if status is ScanStatus.FAILED:
        return ScanTask(
            **common,
            progress=progress if progress is not None else 40,
            error_code=error_code or "INTERNAL_ERROR",
            error_message="fixture failure",
            started_at=started,
            finished_at=FIXED_TIME + timedelta(seconds=30),
        )
    if status is ScanStatus.CANCELLED:
        return ScanTask(
            **common,
            progress=progress if progress is not None else 10,
            started_at=started,
            finished_at=FIXED_TIME + timedelta(seconds=30),
        )
    return ScanTask(
        **common,
        progress=progress if progress is not None else 20,
        current_stage=status.value,
        started_at=started,
    )


def make_llm_request(*, request_id: uuid.UUID | None = None) -> LLMRequest:
    return LLMRequest(
        request_id=request_id or _stable_uuid("llm-request"),
        prompt_version=AI_PROMPT_VERSION,
        system_prompt="You are a repository remediation advisor.",
        user_prompt="Findings: COMP-README-001 HIGH; SEC-001 CRITICAL",
        response_schema_id="ai_advice.v1",
        max_tokens=1200,
        temperature=0.0,
        metadata={"task": "advice"},
    )


def make_llm_response(
    *,
    request: LLMRequest | None = None,
    mode: AIMode = AIMode.mock,
    text: str = '{"summary": "Mock advice"}',
) -> LLMResponse:
    resolved = request or make_llm_request()
    return LLMResponse(
        request_id=resolved.request_id,
        provider="fake-mock" if mode is AIMode.mock else "fake-real",
        model="mock-model-1" if mode is AIMode.mock else "real-model-1",
        provider_mode=mode,
        simulated=mode is AIMode.mock,
        text=text,
        latency_ms=1.0,
    )


def make_ai_advice(
    *,
    report_id: uuid.UUID | None = None,
    mode: AIMode = AIMode.mock,
    status: AIStatus = AIStatus.COMPLETED,
    finding_ids: Sequence[uuid.UUID] = (),
) -> AIAdvice:
    simulated = mode is not AIMode.real
    return AIAdvice(
        id=_stable_uuid(f"ai-advice/{mode.value}"),
        report_id=report_id or _stable_uuid("report"),
        status=status,
        model="mock-model-1" if mode is AIMode.mock else "real-model-1",
        prompt_version=AI_PROMPT_VERSION,
        provider_mode=mode,
        simulated=simulated,
        summary="Add a README and move secrets to environment variables."
        if status is AIStatus.COMPLETED
        else "",
        recommended_environment=RecommendedEnvironment(
            language_runtime="Python 3.12",
            package_manager="pip",
            system_dependencies=("git",),
            env_variables=("GITHUB_TOKEN",),
            setup_commands=("pip install -r requirements.txt",),
        ),
        remediation_plan=(
            RemediationItem(
                priority=Severity.HIGH,
                title="Add README",
                description="Document setup and usage.",
                related_finding_ids=tuple(finding_ids),
                affected_files=("README.md",),
            ),
        )
        if status is AIStatus.COMPLETED
        else (),
        coding_prompt="Create a README.md with installation and usage sections.",
        limitations=("Mock advice is not model generated",),
        created_at=FIXED_TIME,
    )


def make_page(items: Sequence[object], *, page: int = 1, page_size: int = 20) -> Page:
    return Page.build(items=tuple(items), total=len(items), page=page, page_size=page_size)


__all__ = [
    "COMMIT_SHA",
    "FIXED_TIME",
    "SECONDARY_SHA",
    "make_ai_advice",
    "make_commit",
    "make_coverage",
    "make_coverage_contribution",
    "make_deduction_detail",
    "make_dimension",
    "make_evidence",
    "make_file_entry",
    "make_finding",
    "make_inventory",
    "make_llm_request",
    "make_llm_response",
    "make_manifest",
    "make_metadata",
    "make_page",
    "make_project",
    "make_report",
    "make_report_summary",
    "make_repository",
    "make_repository_ref",
    "make_rule_config",
    "make_rule_result",
    "make_scan_context",
    "make_scan_policy",
    "make_scan_task",
    "make_scanner_result",
    "make_score",
    "make_snapshot",
    "make_technology",
    "make_technology_profile",
    "summarize",
]
