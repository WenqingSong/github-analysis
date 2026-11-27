"""Deterministic fixtures for persistence tests.

Every test uses its own temporary SQLite file (never the development database)
and builds objects through the public factories so the domain invariants are
identical to production data.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone

from app.domain.enums import AIMode, AIStatus, Confidence, RiskCategory, Severity
from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report
from app.domain.models.risk import Finding
from app.domain.models.task import ScanTask
from tests.factories.builders import FIXED_TIME, make_ai_advice, make_finding, make_report

UTC = timezone.utc

#: (rule_id, category, severity, confidence, path) — six findings covering every
#: severity/confidence value with distinct fingerprints.
FINDING_SPECS: tuple[tuple[str, RiskCategory, Severity, Confidence, str], ...] = (
    ("SEC-AWS-001", RiskCategory.SECURITY, Severity.CRITICAL, Confidence.HIGH, ".env"),
    ("SEC-KEY-002", RiskCategory.SECURITY, Severity.HIGH, Confidence.LOW, "app/config.py"),
    ("SEC-KEY-003", RiskCategory.SECURITY, Severity.HIGH, Confidence.HIGH, "app/settings.py"),
    ("COMP-README-001", RiskCategory.COMPLETENESS, Severity.MEDIUM, Confidence.MEDIUM, "README.md"),
    ("PLAT-DOCKER-001", RiskCategory.PLATFORM, Severity.LOW, Confidence.HIGH, "Dockerfile"),
    ("PORT-PATH-001", RiskCategory.PORTABILITY, Severity.INFO, Confidence.LOW, "scripts/build.sh"),
)

#: Expected ordering: severity rank, then confidence rank, then path, then rule.
EXPECTED_ORDER: tuple[str, ...] = (
    "SEC-AWS-001",
    "SEC-KEY-003",
    "SEC-KEY-002",
    "COMP-README-001",
    "PLAT-DOCKER-001",
    "PORT-PATH-001",
)


def build_findings(specs: Sequence[tuple] = FINDING_SPECS) -> tuple[Finding, ...]:
    return tuple(
        make_finding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            confidence=confidence,
            path=path,
            title=f"{rule_id} finding",
            description=f"{rule_id} description",
        )
        for rule_id, category, severity, confidence, path in specs
    )


def build_report(
    *,
    repository_id: uuid.UUID,
    task_id: uuid.UUID,
    findings: Sequence[Finding] = (),
    commission: int = 0,
) -> Report:
    """Distinct report id per ``commission`` so forced re-scans are separable."""
    return make_report(
        report_id=uuid.uuid5(uuid.NAMESPACE_URL, f"https://repolens.local/report/{commission}"),
        repository_id=repository_id,
        task_id=task_id,
        findings=tuple(findings),
    )


def queued_task(
    repository_id: uuid.UUID, *, offset_seconds: int = 0, tag: str = "task"
) -> ScanTask:
    """Queued task with a deterministic id and creation offset."""
    return ScanTask(
        id=uuid.uuid5(uuid.NAMESPACE_URL, f"https://repolens.local/{tag}/{offset_seconds}"),
        repository_id=repository_id,
        created_at=FIXED_TIME + timedelta(seconds=offset_seconds),
    )


def advance_task(task: ScanTask, **changes: object) -> ScanTask:
    """Build a new validated task state (never a ``model_copy`` bypass)."""
    payload = task.model_dump(mode="python")
    payload.update(changes)
    return ScanTask.model_validate(payload)


def advice_for(
    report_id: uuid.UUID,
    *,
    mode: AIMode,
    prompt_version: str = "1.0.0",
    status: AIStatus = AIStatus.COMPLETED,
    finding_ids: Sequence[uuid.UUID] = (),
    model: str | None = None,
    created_at: datetime | None = None,
) -> AIAdvice:
    """Build an ``AIAdvice`` with an explicit cache identity.

    ``model_validate`` is used on a dumped payload so the public model remains
    the only constructor of record (no ``model_copy`` bypass).
    """
    base = make_ai_advice(report_id=report_id, mode=mode, finding_ids=finding_ids)
    payload = base.model_dump(mode="python")
    payload.update(
        {
            "id": uuid.uuid5(
                uuid.NAMESPACE_URL,
                "https://repolens.local/advice/"
                f"{report_id}/{mode.value}/{prompt_version}/{status.value}",
            ),
            "prompt_version": prompt_version,
            "status": status,
            "simulated": mode is not AIMode.real,
            "model": model or ("mock-model-1" if mode is AIMode.mock else "real-model-1"),
            "created_at": created_at or datetime.now(tz=UTC),
        }
    )
    if status is not AIStatus.COMPLETED:
        payload.update({"summary": "", "remediation_plan": (), "coding_prompt": None})
        if status is AIStatus.FAILED:
            payload["error_code"] = "AI_PROVIDER_FAILED"
    return AIAdvice.model_validate(payload)


__all__ = [
    "EXPECTED_ORDER",
    "FINDING_SPECS",
    "advance_task",
    "advice_for",
    "build_findings",
    "build_report",
    "queued_task",
]
