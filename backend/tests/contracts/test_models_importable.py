"""Acceptance test 2: every public model imports, validates and is immutable."""

from __future__ import annotations

import typing
import uuid
from datetime import datetime, timezone
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

import app.domain.models as models

PUBLIC_MODEL_NAMES = (
    "RepositoryRef",
    "RepositoryMetadata",
    "Repository",
    "CommitInfo",
    "RepositorySnapshot",
    "FileEntry",
    "FileInventory",
    "Technology",
    "DetectedProject",
    "DependencyManifest",
    "TechnologyProfile",
    "ScannerResult",
    "RuleResult",
    "CoverageContribution",
    "ScanPolicy",
    "Finding",
    "Evidence",
    "RiskSummary",
    "ReadinessScore",
    "DimensionScore",
    "DeductionDetail",
    "ScanCoverage",
    "ScanTask",
    "ScanProgressEvent",
    "Report",
    "ReportSummary",
    "ReportCacheKey",
    "AIAdvice",
    "RecommendedEnvironment",
    "RemediationItem",
    "LLMRequest",
    "LLMResponse",
    "AggregationOutcome",
    "ScoreInput",
)


def _published_models() -> list[type[BaseModel]]:
    return [
        getattr(models, name)
        for name in PUBLIC_MODEL_NAMES
        if isinstance(getattr(models, name), type) and issubclass(getattr(models, name), BaseModel)
    ]


def test_all_public_models_are_exported() -> None:
    missing = [name for name in PUBLIC_MODEL_NAMES if not hasattr(models, name)]
    assert missing == []


def test_every_public_model_is_a_pydantic_model() -> None:
    for name in PUBLIC_MODEL_NAMES:
        candidate = getattr(models, name)
        assert issubclass(candidate, BaseModel), f"{name} must be a Pydantic model"


def test_models_are_frozen(report) -> None:
    with pytest.raises(ValidationError):
        report.commit_sha = "b" * 40


def test_models_reject_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        models.FileEntry(path="a.py", size_bytes=1, is_text=True, unexpected=1)


def test_no_public_field_degrades_to_any() -> None:
    def contains_any(annotation: Any) -> bool:
        if annotation is Any:
            return True
        return any(contains_any(arg) for arg in typing.get_args(annotation))

    offenders: list[str] = []
    for model in _published_models():
        for field_name, field in model.model_fields.items():
            if contains_any(field.annotation):
                offenders.append(f"{model.__name__}.{field_name}")
    assert offenders == []


def test_scan_context_is_a_runtime_dataclass() -> None:
    assert isinstance(models.ScanContext, type)
    assert not issubclass(models.ScanContext, BaseModel)
    annotations = models.ScanContext.__dataclass_fields__
    for required in (
        "task_id",
        "inventory",
        "reader",
        "policy",
        "rule_config",
        "deadline_monotonic",
    ):
        assert required in annotations


def test_page_generic_validates_total_pages() -> None:
    page = models.Page.build(items=(1, 2, 3), total=7, page=1, page_size=3)
    assert page.total_pages == 3
    with pytest.raises(ValidationError):
        models.Page(items=(1,), total=7, page=1, page_size=3, total_pages=99)


def test_entity_ids_are_uuid() -> None:
    with pytest.raises(ValidationError):
        models.ScanTask(
            id="not-a-uuid",  # type: ignore[arg-type]
            repository_id=uuid.uuid4(),
            created_at=datetime.now(tz=timezone.utc),
        )
