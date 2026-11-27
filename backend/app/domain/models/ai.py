"""AI advice, LLM transport and remediation models."""

from __future__ import annotations

from typing import Self
from uuid import UUID

from pydantic import Field, model_validator

from app.domain.enums import AIMode, AIStatus, Severity
from app.domain.models.common import DomainModel, PosixRelativePath, UtcDateTime


class RecommendedEnvironment(DomainModel):
    """Environment advice. Must never contain secret *values*, only names."""

    language_runtime: str | None = Field(default=None, max_length=200)
    package_manager: str | None = Field(default=None, max_length=100)
    system_dependencies: tuple[str, ...] = ()
    env_variables: tuple[str, ...] = ()
    setup_commands: tuple[str, ...] = ()
    notes: str | None = Field(default=None, max_length=2000)


class RemediationItem(DomainModel):
    priority: Severity = Severity.MEDIUM
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    related_finding_ids: tuple[UUID, ...] = ()
    affected_files: tuple[PosixRelativePath, ...] = ()

    @model_validator(mode="after")
    def _check_item(self) -> Self:
        if len(set(self.related_finding_ids)) != len(self.related_finding_ids):
            raise ValueError("related_finding_ids must not contain duplicates")
        if len(set(self.affected_files)) != len(self.affected_files):
            raise ValueError("affected_files must not contain duplicates")
        return self


class AIAdvice(DomainModel):
    """AI generated remediation advice for one report.

    ``provider_mode`` + ``simulated`` make mock output impossible to mistake for
    a real model response: ``mock`` implies ``simulated=True`` and ``real``
    implies ``simulated=False``.
    """

    id: UUID
    report_id: UUID
    status: AIStatus
    model: str = Field(min_length=1, max_length=200)
    prompt_version: str = Field(min_length=1, max_length=32)
    provider_mode: AIMode
    simulated: bool
    summary: str = Field(default="", max_length=4000)
    recommended_environment: RecommendedEnvironment | None = None
    remediation_plan: tuple[RemediationItem, ...] = ()
    coding_prompt: str | None = Field(default=None, max_length=20000)
    limitations: tuple[str, ...] = ()
    error_code: str | None = Field(default=None, max_length=64)
    created_at: UtcDateTime

    @model_validator(mode="after")
    def _check_mode(self) -> Self:
        if self.provider_mode is AIMode.mock and not self.simulated:
            raise ValueError("mock advice must be marked simulated")
        if self.provider_mode is AIMode.real and self.simulated:
            raise ValueError("real advice must not be marked simulated")
        if self.provider_mode is AIMode.disabled and self.status is not AIStatus.NOT_CONFIGURED:
            raise ValueError("disabled advice must have status NOT_CONFIGURED")
        if self.status is AIStatus.COMPLETED and not self.summary:
            raise ValueError("completed advice requires a summary")
        if self.status is AIStatus.FAILED and self.error_code is None:
            raise ValueError("failed advice requires an error_code")
        return self

    @property
    def referenced_finding_ids(self) -> frozenset[UUID]:
        return frozenset(
            finding_id for item in self.remediation_plan for finding_id in item.related_finding_ids
        )


class LLMRequest(DomainModel):
    """Redacted request sent to a provider.

    ``user_prompt`` must already be sanitised by the AI advisor: it may contain
    rule ids, paths, severities and redacted snippets, never secrets or file
    bodies.
    """

    request_id: UUID
    prompt_version: str = Field(min_length=1, max_length=32)
    system_prompt: str = Field(min_length=1, max_length=20000)
    user_prompt: str = Field(min_length=1, max_length=100000)
    response_schema_id: str | None = Field(default=None, max_length=100)
    max_tokens: int | None = Field(default=None, gt=0, le=32000)
    temperature: float | None = Field(default=None, ge=0, le=2)
    metadata: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_metadata(self) -> Self:
        if len(self.metadata) > 20:
            raise ValueError("metadata must not exceed 20 entries")
        if any(len(key) > 60 or len(value) > 200 for key, value in self.metadata.items()):
            raise ValueError("metadata keys/values are too long")
        return self


class LLMResponse(DomainModel):
    """Raw provider response. Parsing/validation belongs to the AI advisor."""

    request_id: UUID
    provider: str = Field(min_length=1, max_length=100)
    model: str = Field(min_length=1, max_length=200)
    provider_mode: AIMode
    simulated: bool
    text: str = Field(default="", max_length=200000)
    finish_reason: str = Field(default="stop", max_length=40)
    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)
    latency_ms: float = Field(default=0.0, ge=0)
    error_code: str | None = Field(default=None, max_length=64)
    error_message: str | None = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def _check_response(self) -> Self:
        if self.provider_mode is AIMode.mock and not self.simulated:
            raise ValueError("mock responses must be marked simulated")
        if self.provider_mode is AIMode.real and self.simulated:
            raise ValueError("real responses must not be marked simulated")
        if self.error_code is not None and self.text:
            raise ValueError("failed responses must not contain text")
        return self


__all__ = [
    "AIAdvice",
    "LLMRequest",
    "LLMResponse",
    "RecommendedEnvironment",
    "RemediationItem",
]
