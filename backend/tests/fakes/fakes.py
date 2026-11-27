"""Test doubles implementing the frozen ports.

These fakes are test-only. They must never be registered in the application
container (see CONTRACTS.md §9).
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import uuid
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone

from app.core.errors import AppError, ErrorCode
from app.domain.enums import (
    AIMode,
    Confidence,
    RepositoryProviderName,
    RiskCategory,
    ScanStatus,
    Severity,
)
from app.domain.models.aggregation import AggregationOutcome, ScoreInput
from app.domain.models.ai import AIAdvice, LLMRequest, LLMResponse
from app.domain.models.common import Page
from app.domain.models.report import Report, ReportCacheKey, ReportSummary
from app.domain.models.repository import CommitInfo, Repository, RepositoryMetadata, RepositoryRef
from app.domain.models.risk import Finding, RiskSummary, SecretMatch, SecretScanResult
from app.domain.models.scanning import ScanContext, ScannerResult
from app.domain.models.scoring import ReadinessScore
from app.domain.models.snapshot import FileInventory, RepositorySnapshot
from app.domain.models.task import ScanTask
from app.domain.models.technology import TechnologyProfile
from app.domain.ports.files import FileNotEligibleError, FileNotFoundInSnapshotError
from app.domain.ports.llm import LLMProviderError, LLMProviderTimeoutError
from app.domain.ports.persistence import FindingQuery

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_CONFIDENCE_ORDER = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}


def _finding_sort_key(finding: Finding) -> tuple:
    path = next(
        (evidence.file_path for evidence in finding.evidence if evidence.file_path is not None),
        "",
    )
    return (
        _SEVERITY_ORDER[finding.severity],
        _CONFIDENCE_ORDER[finding.confidence],
        path,
        finding.rule_id,
        str(finding.id),
    )


class InMemoryFileReader:
    """``FileReader`` over a dict of POSIX path -> text."""

    def __init__(
        self,
        files: dict[str, str] | None = None,
        *,
        not_eligible: Iterable[str] = (),
        too_large: Iterable[str] = (),
        undecodable: Iterable[str] = (),
    ) -> None:
        self.files = dict(files or {})
        self.not_eligible = set(not_eligible)
        self.too_large = set(too_large)
        self.undecodable = set(undecodable)
        self.reads: list[str] = []

    def read_text(self, path: str) -> str:
        self.reads.append(path)
        if path in self.files:
            if path in self.not_eligible:
                raise FileNotEligibleError(path)
            if path in self.too_large:
                from app.domain.ports.files import FileTooLargeError

                raise FileTooLargeError(path)
            if path in self.undecodable:
                from app.domain.ports.files import FileDecodeError

                raise FileDecodeError(path)
            return self.files[path]
        raise FileNotFoundInSnapshotError(path)


class FakeRepositoryProvider:
    provider = RepositoryProviderName.GITHUB

    def __init__(
        self,
        *,
        ref: RepositoryRef | None = None,
        metadata: RepositoryMetadata | None = None,
        commit: CommitInfo | None = None,
        snapshot: RepositorySnapshot | None = None,
        fail_on: str | None = None,
        error: AppError | None = None,
    ) -> None:
        self.ref = ref
        self.metadata = metadata
        self.commit = commit
        self.snapshot = snapshot
        self.fail_on = fail_on
        self.error = error or AppError(ErrorCode.REPOSITORY_NOT_FOUND)
        self.calls: list[str] = []

    def _maybe_fail(self, operation: str) -> None:
        self.calls.append(operation)
        if self.fail_on == operation:
            raise self.error

    def validate_url(self, url: str) -> RepositoryRef:
        self._maybe_fail("validate_url")
        if self.ref is None:
            raise AssertionError("FakeRepositoryProvider.ref not configured")
        return self.ref

    async def get_metadata(self, ref: RepositoryRef) -> RepositoryMetadata:
        self._maybe_fail("get_metadata")
        if self.metadata is None:
            raise AssertionError("FakeRepositoryProvider.metadata not configured")
        return self.metadata

    async def resolve_commit(self, ref: RepositoryRef, branch: str) -> CommitInfo:
        self._maybe_fail("resolve_commit")
        if self.commit is None:
            raise AssertionError("FakeRepositoryProvider.commit not configured")
        return self.commit

    async def fetch_snapshot(self, ref: RepositoryRef, commit_sha: str) -> RepositorySnapshot:
        self._maybe_fail("fetch_snapshot")
        if self.snapshot is None:
            raise AssertionError("FakeRepositoryProvider.snapshot not configured")
        return self.snapshot


class FakeTechnologyDetector:
    detector_id = "fake-technology"
    version = "1.0.0"

    def __init__(self, profile: TechnologyProfile) -> None:
        self.profile = profile
        self.calls: list[str] = []

    def detect(self, inventory: FileInventory, reader) -> TechnologyProfile:
        self.calls.append(inventory.commit_sha)
        return self.profile


class FakeScanner:
    def __init__(
        self,
        result: ScannerResult,
        *,
        raise_error: Exception | None = None,
    ) -> None:
        self.result = result
        self.raise_error = raise_error
        self.calls: int = 0
        self.scanner_id = result.scanner_id
        self.category = result.category
        self.version = result.scanner_version

    def scan(self, context: ScanContext) -> ScannerResult:
        self.calls += 1
        context.check_budget()
        if self.raise_error is not None:
            raise self.raise_error
        return self.result


class FakeRiskAggregator:
    """Returns a pre-built outcome; global merging is BE-05's job to test."""

    aggregator_id = "fake-aggregator"
    version = "1.0.0"

    def __init__(self, outcome: AggregationOutcome | None = None) -> None:
        self.outcome = outcome
        self.calls: list[int] = []

    def aggregate(self, results: Sequence[ScannerResult], policy) -> AggregationOutcome:
        self.calls.append(len(results))
        if self.outcome is None:
            raise AssertionError("FakeRiskAggregator.outcome not configured")
        return self.outcome


class FakeScoreEngine:
    engine_id = "fake-score-engine"
    version = "1.0.0"

    def __init__(self, score: ReadinessScore) -> None:
        self.score_value = score
        self.inputs: list[ScoreInput] = []

    def score(self, score_input: ScoreInput) -> ReadinessScore:
        self.inputs.append(score_input)
        return self.score_value


class FakeRepositoryStore:
    def __init__(self) -> None:
        self.items: dict[uuid.UUID, Repository] = {}

    def upsert(self, metadata: RepositoryMetadata) -> Repository:
        for existing in self.items.values():
            if (
                existing.provider is metadata.provider
                and existing.provider_repository_id == metadata.provider_repository_id
            ):
                updated = existing.model_copy(
                    update={
                        "default_branch": metadata.default_branch,
                        "full_name": metadata.full_name,
                        "updated_at": metadata.fetched_at,
                    }
                )
                self.items[updated.id] = updated
                return updated
        created = Repository(
            id=uuid.uuid4(),
            provider=metadata.provider,
            provider_repository_id=metadata.provider_repository_id,
            owner=metadata.owner,
            name=metadata.name,
            full_name=metadata.full_name,
            default_branch=metadata.default_branch,
            created_at=metadata.fetched_at,
            updated_at=metadata.fetched_at,
        )
        self.items[created.id] = created
        return created

    def get(self, repository_id: uuid.UUID) -> Repository | None:
        return self.items.get(repository_id)

    def get_by_provider_id(
        self,
        provider: RepositoryProviderName,
        provider_repository_id: int,
    ) -> Repository | None:
        return next(
            (
                repository
                for repository in self.items.values()
                if repository.provider is provider
                and repository.provider_repository_id == provider_repository_id
            ),
            None,
        )


class FakeScanTaskStore:
    def __init__(self) -> None:
        self.items: dict[uuid.UUID, ScanTask] = {}

    def create(self, task: ScanTask) -> ScanTask:
        if task.id in self.items:
            raise ValueError(f"task {task.id} already exists")
        self.items[task.id] = task
        return task

    def get(self, task_id: uuid.UUID) -> ScanTask | None:
        return self.items.get(task_id)

    def update(self, task: ScanTask) -> ScanTask:
        self.items[task.id] = task
        return task

    def find_active(
        self,
        repository_id: uuid.UUID,
        commit_sha: str | None = None,
    ) -> ScanTask | None:
        for task in self.items.values():
            if task.repository_id != repository_id or task.is_terminal:
                continue
            if commit_sha is not None and task.commit_sha not in {None, commit_sha}:
                continue
            return task
        return None

    def list_by_repository(
        self,
        repository_id: uuid.UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[ScanTask]:
        tasks = sorted(
            (task for task in self.items.values() if task.repository_id == repository_id),
            key=lambda task: (task.created_at, str(task.id)),
            reverse=True,
        )
        window = tasks[(page - 1) * page_size : page * page_size]
        return Page.build(items=tuple(window), total=len(tasks), page=page, page_size=page_size)

    def fail_stale_active(self, *, reason: str) -> int:
        changed = 0
        for task in list(self.items.values()):
            if task.is_terminal:
                continue
            finished = task.started_at or task.created_at
            self.items[task.id] = ScanTask(
                id=task.id,
                repository_id=task.repository_id,
                commit_sha=task.commit_sha,
                status=ScanStatus.FAILED,
                progress=task.progress,
                current_stage=task.current_stage,
                cache_hit=task.cache_hit,
                error_code=ErrorCode.SCAN_INTERRUPTED.value,
                error_message=reason,
                created_at=task.created_at,
                started_at=task.started_at,
                finished_at=finished,
            )
            changed += 1
        return changed


class FakeReportStore:
    """Implements both ``ReportStore`` and ``FindingStore``."""

    def __init__(self) -> None:
        self.reports: dict[uuid.UUID, Report] = {}
        self.order: list[uuid.UUID] = []

    def save(self, report: Report) -> Report:
        if report.id in self.reports:
            raise ValueError("reports are immutable; a re-scan must create a new report")
        self.reports[report.id] = report
        self.order.append(report.id)
        return report

    def get(self, report_id: uuid.UUID) -> Report | None:
        return self.reports.get(report_id)

    def get_summary(self, report_id: uuid.UUID) -> ReportSummary | None:
        report = self.reports.get(report_id)
        if report is None:
            return None
        return ReportSummary(
            id=report.id,
            repository_id=report.repository_id,
            commit_sha=report.commit_sha,
            branch=report.branch,
            final_score=report.score.final_score,
            readiness_level=report.score.readiness_level,
            coverage_status=report.coverage.status,
            findings_total=report.risk_summary.total_findings,
            critical_count=report.risk_summary.by_severity[Severity.CRITICAL],
            high_count=report.risk_summary.by_severity[Severity.HIGH],
            ai_status=report.ai_status,
            cache_hit=False,
            created_at=report.created_at,
        )

    def get_score(self, report_id: uuid.UUID) -> ReadinessScore | None:
        report = self.reports.get(report_id)
        return report.score if report else None

    def list_by_repository(
        self,
        repository_id: uuid.UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[ReportSummary]:
        ids = [rid for rid in self.order if self.reports[rid].repository_id == repository_id]
        summaries = [self.get_summary(rid) for rid in reversed(ids)]
        window = [summary for summary in summaries if summary is not None]
        slice_ = window[(page - 1) * page_size : page * page_size]
        return Page.build(items=tuple(slice_), total=len(window), page=page, page_size=page_size)

    def latest_for_commit(self, repository_id: uuid.UUID, commit_sha: str) -> Report | None:
        for report_id in reversed(self.order):
            report = self.reports[report_id]
            if report.repository_id == repository_id and report.commit_sha == commit_sha:
                return report
        return None

    # --- FindingStore -----------------------------------------------------
    def _filtered(self, report_id: uuid.UUID, query: FindingQuery) -> list[Finding]:
        report = self.reports.get(report_id)
        if report is None:
            return []
        findings = [
            finding
            for finding in report.findings
            if (query.category is None or finding.category is query.category)
            and (query.severity is None or finding.severity is query.severity)
            and (query.confidence is None or finding.confidence is query.confidence)
        ]
        return sorted(findings, key=_finding_sort_key)

    def list_findings(self, report_id: uuid.UUID, query: FindingQuery) -> Page[Finding]:
        findings = self._filtered(report_id, query)
        start = (query.page - 1) * query.page_size
        window = findings[start : start + query.page_size]
        return Page.build(
            items=tuple(window), total=len(findings), page=query.page, page_size=query.page_size
        )

    def get_finding(self, report_id: uuid.UUID, finding_id: uuid.UUID) -> Finding | None:
        report = self.reports.get(report_id)
        if report is None:
            return None
        return next((finding for finding in report.findings if finding.id == finding_id), None)

    def count_by_severity(self, report_id: uuid.UUID) -> dict[Severity, int]:
        report = self.reports.get(report_id)
        counts = dict.fromkeys(Severity, 0)
        if report is None:
            return counts
        for finding in report.findings:
            counts[finding.severity] += 1
        return counts


class FakeAIAdviceStore:
    def __init__(self) -> None:
        self.items: list[AIAdvice] = []

    def save(self, advice: AIAdvice) -> AIAdvice:
        self.items.append(advice)
        return advice

    def get_latest(self, report_id: uuid.UUID, *, mode: AIMode | None = None) -> AIAdvice | None:
        matches = [
            advice
            for advice in self.items
            if advice.report_id == report_id and (mode is None or advice.provider_mode is mode)
        ]
        return matches[-1] if matches else None

    def list_by_report(
        self,
        report_id: uuid.UUID,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> Page[AIAdvice]:
        matches = [advice for advice in self.items if advice.report_id == report_id]
        window = matches[(page - 1) * page_size : page * page_size]
        return Page.build(items=tuple(window), total=len(matches), page=page, page_size=page_size)


class FakeReportCache:
    def __init__(self) -> None:
        self.keys: dict[str, uuid.UUID] = {}
        self.reports: dict[uuid.UUID, Report] = {}

    def lookup(self, key: ReportCacheKey) -> Report | None:
        report_id = self.keys.get(key.to_string())
        if report_id is None:
            return None
        report = self.reports.get(report_id)
        if report is None or not report.is_cacheable:
            return None
        return report

    def store(self, key: ReportCacheKey, report_id: uuid.UUID) -> None:
        report = self.reports.get(report_id)
        if report is not None and not report.is_cacheable:
            raise ValueError("partial reports must not enter the cache")
        self.keys[key.to_string()] = report_id

    def invalidate(self, key: ReportCacheKey) -> None:
        self.keys.pop(key.to_string(), None)


class FakeSecretEngine:
    engine_id = "fake-gitleaks"

    def __init__(
        self,
        matches: Sequence[SecretMatch] = (),
        *,
        available: bool = True,
        error: str | None = None,
    ) -> None:
        self.matches = tuple(matches)
        self.available = available
        self.error = error

    def is_available(self) -> bool:
        return self.available

    def scan(self, inventory: FileInventory, reader) -> SecretScanResult:
        if not self.available:
            return SecretScanResult(
                engine_id=self.engine_id,
                available=False,
                error=self.error or "gitleaks unavailable",
            )
        return SecretScanResult(engine_id=self.engine_id, available=True, matches=self.matches)


class FakeRedactor:
    _PATTERN = re.compile(r"(?i)(token|secret|password|api[_-]?key)\s*[:=]\s*\S+")

    def redact(self, text: str) -> str:
        return self._PATTERN.sub(lambda match: f"{match.group(1)}=<REDACTED>", text)

    def hash_secret(self, value: str) -> str:
        return hashlib.sha256(f"fake-hmac|{value}".encode()).hexdigest()[:16]


class FakeLLMProvider:
    """Deterministic provider used by AI tests.

    ``scenario`` selects the failure mode:
    ``success`` | ``malformed_json`` | ``timeout`` | ``error`` | ``empty``.
    """

    provider = "fake-llm"
    mode = AIMode.mock

    def __init__(self, *, scenario: str = "success", delay_ms: int = 0) -> None:
        self.scenario = scenario
        self.delay_ms = delay_ms
        self.calls: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls.append(request)
        if self.delay_ms:
            await asyncio.sleep(self.delay_ms / 1000)
        if self.scenario == "timeout":
            raise LLMProviderTimeoutError("fake timeout")
        if self.scenario == "error":
            raise LLMProviderError("fake provider error")
        text = {
            "success": '{"summary": "Mock advice", "remediation_plan": []}',
            "malformed_json": '{"summary": "unterminated',
            "empty": "",
        }.get(self.scenario, "{}")
        return LLMResponse(
            request_id=request.request_id,
            provider=self.provider,
            model="mock-model-1",
            provider_mode=AIMode.mock,
            simulated=True,
            text=text,
            finish_reason="stop",
            prompt_tokens=12,
            completion_tokens=8,
            latency_ms=1.0,
        )


class FakeScanPipeline:
    def __init__(self) -> None:
        self.started: list[uuid.UUID] = []
        self.cancelled: list[uuid.UUID] = []
        self.fail_with: Exception | None = None

    async def run(self, task_id: uuid.UUID) -> None:
        self.started.append(task_id)
        if self.fail_with is not None:
            raise self.fail_with

    async def cancel(self, task_id: uuid.UUID) -> bool:
        self.cancelled.append(task_id)
        return True


class FakeClock:
    def __init__(self, start: datetime | None = None, *, tick: float = 0.0) -> None:
        self._now = start or datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        self._monotonic = 1000.0
        self._tick = tick

    def now(self) -> datetime:
        return self._now

    def monotonic(self) -> float:
        self._monotonic += self._tick
        return self._monotonic

    def advance(self, seconds: float) -> None:
        from datetime import timedelta

        self._now = self._now + timedelta(seconds=seconds)
        self._monotonic += seconds


def make_secret_match(path: str = ".env", line: int = 3) -> SecretMatch:
    return SecretMatch(
        engine_id="fake-gitleaks",
        rule_id="gitleaks.aws-access-token",
        path=path,
        line=line,
        secret_hash="a" * 16,
        snippet="AWS_ACCESS_KEY_ID=<REDACTED>",
        entropy=4.2,
    )


def make_aggregation_outcome(
    findings: Iterable[Finding] = (),
    *,
    coverage,
) -> AggregationOutcome:
    items = tuple(findings)
    by_severity = dict.fromkeys(Severity, 0)
    by_category = dict.fromkeys(RiskCategory, 0)
    for finding in items:
        by_severity[finding.severity] += 1
        by_category[finding.category] += 1
    summary = RiskSummary(
        total_findings=len(items),
        by_severity=by_severity,
        by_category=by_category,
        highest_severity=next(
            (severity for severity in Severity if by_severity[severity] > 0), None
        ),
        critical_high_confidence_count=sum(
            1
            for finding in items
            if finding.severity is Severity.CRITICAL and finding.confidence is Confidence.HIGH
        ),
    )
    return AggregationOutcome(findings=items, risk_summary=summary, coverage=coverage)


__all__ = [
    "FakeAIAdviceStore",
    "FakeClock",
    "FakeLLMProvider",
    "FakeRedactor",
    "FakeReportCache",
    "FakeReportStore",
    "FakeRepositoryProvider",
    "FakeRepositoryStore",
    "FakeRiskAggregator",
    "FakeScanPipeline",
    "FakeScanTaskStore",
    "FakeScanner",
    "FakeScoreEngine",
    "FakeSecretEngine",
    "FakeTechnologyDetector",
    "InMemoryFileReader",
    "make_aggregation_outcome",
    "make_secret_match",
]
