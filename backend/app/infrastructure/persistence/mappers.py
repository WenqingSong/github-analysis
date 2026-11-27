"""Row <-> domain mapping.

Persistence stores *payload JSON* for value objects that are always read as part
of their parent aggregate, and dedicated columns only for values that must be
filtered, ordered or projected. Every read goes through
``model_validate`` so the public models (and their invariants) remain the single
source of truth — the ORM never becomes a second schema.

JSON payloads are produced with ``model_dump(mode="python")`` and a strict
default encoder that keeps ``Decimal`` values as decimal strings. This avoids
float rounding on the way back in (``Decimal`` stays exact) and keeps UUIDs,
timestamps and enums canonical.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID

from pydantic import BaseModel

from app.domain.enums import Confidence, RepositoryProviderName, ScanStatus, Severity
from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report, ReportSummary
from app.domain.models.repository import Repository
from app.domain.models.risk import Finding
from app.domain.models.scoring import ReadinessScore
from app.domain.models.task import ScanTask
from app.domain.security.paths import PathSanitizer
from app.infrastructure.persistence.orm import (
    AIAdviceRow,
    FindingRow,
    ReportRow,
    ReportScoreRow,
    RepositoryRow,
    ScanTaskRow,
)

UTC = timezone.utc

#: Frozen display/sort precedence (CRITICAL first, HIGH confidence first).
SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}


# ---------------------------------------------------------------------------
# JSON payloads
# ---------------------------------------------------------------------------
def _json_default(value: object) -> str:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return str(value.value)
    raise TypeError(f"cannot persist value of type {type(value).__name__}")


def dump_model(model: BaseModel) -> str:
    """Serialise a public model to a canonical JSON payload."""
    return json.dumps(
        model.model_dump(mode="python"),
        default=_json_default,
        sort_keys=True,
        ensure_ascii=False,
    )


def dump_models(models: Iterable[BaseModel]) -> str:
    """Serialise a sequence of public models to a canonical JSON array."""
    return json.dumps(
        [model.model_dump(mode="python") for model in models],
        default=_json_default,
        sort_keys=True,
        ensure_ascii=False,
    )


def load_json(payload: str) -> Any:
    return json.loads(payload)


def load_model[ModelT: BaseModel](model_type: type[ModelT], payload: str) -> ModelT:
    """Validate a stored payload through the public model (fail closed)."""
    return model_type.model_validate(load_json(payload))


# ---------------------------------------------------------------------------
# Repository
# ---------------------------------------------------------------------------
def repository_from_row(row: RepositoryRow) -> Repository:
    return Repository(
        id=UUID(row.id),
        provider=RepositoryProviderName(row.provider),
        provider_repository_id=row.provider_repository_id,
        owner=row.owner,
        name=row.name,
        full_name=row.full_name,
        default_branch=row.default_branch,
        created_at=row.created_at,
        updated_at=row.updated_at,
        last_scanned_at=row.last_scanned_at,
    )


# ---------------------------------------------------------------------------
# Scan task
# ---------------------------------------------------------------------------
def task_from_row(row: ScanTaskRow) -> ScanTask:
    return ScanTask(
        id=UUID(row.id),
        repository_id=UUID(row.repository_id),
        commit_sha=row.commit_sha,
        status=ScanStatus(row.status),
        progress=row.progress,
        current_stage=row.current_stage,
        report_id=UUID(row.report_id) if row.report_id else None,
        cache_hit=bool(row.cache_hit),
        error_code=row.error_code,
        error_message=row.error_message,
        created_at=row.created_at,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def apply_task_to_row(row: ScanTaskRow, task: ScanTask) -> None:
    row.commit_sha = task.commit_sha
    row.status = task.status.value
    row.progress = task.progress
    row.current_stage = task.current_stage
    row.report_id = str(task.report_id) if task.report_id is not None else None
    row.cache_hit = task.cache_hit
    row.error_code = task.error_code
    row.error_message = task.error_message
    row.started_at = task.started_at
    row.finished_at = task.finished_at


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------
def primary_path(finding: Finding) -> str:
    """First evidence path, used for stable ordering (missing files sort first)."""
    for evidence in finding.evidence:
        if evidence.file_path is not None:
            return evidence.file_path
    return ""


def finding_from_row(row: FindingRow, sanitizer: PathSanitizer | None = None) -> Finding:
    """Rebuild one finding, with a read-side path redaction fallback.

    Rows written by the current version already hold redacted paths. A row that
    predates BE-FIX-03 may still carry a raw credential-shaped file name, so the
    sanitiser is applied again on every read (idempotent, and the fingerprint is
    never recomputed).
    """
    finding = load_model(Finding, row.payload_json)
    return finding if sanitizer is None else sanitizer.finding(finding)


# ---------------------------------------------------------------------------
# Report / summary / score
# ---------------------------------------------------------------------------
def report_from_rows(
    report_row: ReportRow,
    score_row: ReportScoreRow,
    finding_rows: list[FindingRow] | tuple[FindingRow, ...],
    *,
    sanitizer: PathSanitizer | None = None,
) -> Report:
    """Reconstruct the aggregate; ``Report`` validators re-check every invariant.

    ``sanitizer`` is the read-side safety net for reports persisted before
    BE-FIX-03: historical rows can still contain a credential-shaped path.
    """
    report = Report.model_validate(
        {
            "id": report_row.id,
            "repository_id": report_row.repository_id,
            "task_id": report_row.task_id,
            "provider": report_row.provider,
            "provider_repository_id": report_row.provider_repository_id,
            "commit_sha": report_row.commit_sha,
            "branch": report_row.branch,
            "schema_version": report_row.schema_version,
            "engine_version": report_row.engine_version,
            "rule_version": report_row.rule_version,
            "scoring_version": report_row.scoring_version,
            "scan_policy_version": report_row.scan_policy_version,
            "scan_config_hash": report_row.scan_config_hash,
            "technologies": load_json(report_row.technologies_json),
            "projects": load_json(report_row.projects_json),
            "coverage": load_json(report_row.coverage_json),
            "score": load_json(score_row.payload_json),
            "risk_summary": load_json(report_row.risk_summary_json),
            "rule_results": load_json(report_row.rule_results_json),
            "findings": [load_json(row.payload_json) for row in finding_rows],
            "ai_status": report_row.ai_status,
            "created_at": report_row.created_at,
        }
    )
    return report if sanitizer is None else sanitizer.report(report)


def score_from_row(score_row: ReportScoreRow) -> ReadinessScore:
    return load_model(ReadinessScore, score_row.payload_json)


def summary_from_row(row: ReportRow) -> ReportSummary:
    """Projection from denormalised columns (no payload parsing)."""
    return ReportSummary(
        id=UUID(row.id),
        repository_id=UUID(row.repository_id),
        commit_sha=row.commit_sha,
        branch=row.branch,
        final_score=row.final_score,
        readiness_level=row.readiness_level,
        coverage_status=row.coverage_status,
        findings_total=row.findings_total,
        critical_count=row.critical_count,
        high_count=row.high_count,
        ai_status=row.ai_status,
        cache_hit=False,
        created_at=row.created_at,
    )


# ---------------------------------------------------------------------------
# AI advice
# ---------------------------------------------------------------------------
def advice_from_row(row: AIAdviceRow) -> AIAdvice:
    return load_model(AIAdvice, row.payload_json)


def compute_sanitized_context_hash(
    report_row: ReportRow,
    finding_rows: list[FindingRow] | tuple[FindingRow, ...],
) -> str:
    """Deterministic fingerprint of the *sanitised* AI input context.

    Only identifiers and classification values are included — never snippets,
    descriptions or file contents. It is stored next to the advice so the AI
    layer can prove that an advice was produced for the current report context
    instead of reusing a stale one keyed on ``report_id`` alone.
    """
    payload = {
        "report_id": report_row.id,
        "commit_sha": report_row.commit_sha,
        "engine_version": report_row.engine_version,
        "rule_version": report_row.rule_version,
        "scoring_version": report_row.scoring_version,
        "scan_config_hash": report_row.scan_config_hash,
        "findings": [
            {
                "fingerprint": row.fingerprint,
                "rule_id": row.rule_id,
                "category": row.category,
                "severity": row.severity,
                "confidence": row.confidence,
                "path": row.primary_path,
            }
            for row in sorted(finding_rows, key=lambda item: item.fingerprint)
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = [
    "CONFIDENCE_RANK",
    "SEVERITY_RANK",
    "advice_from_row",
    "apply_task_to_row",
    "compute_sanitized_context_hash",
    "dump_model",
    "dump_models",
    "finding_from_row",
    "load_json",
    "load_model",
    "primary_path",
    "report_from_rows",
    "repository_from_row",
    "score_from_row",
    "summary_from_row",
    "task_from_row",
]
