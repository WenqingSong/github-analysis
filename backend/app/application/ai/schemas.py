"""Wire schema for model output (``ai_advice.v1``).

This is the *transport* contract the model must satisfy, not a second public
domain model: it reuses the frozen :class:`RecommendedEnvironment` and
:class:`RemediationItem` value objects and only adds the response envelope.
The public :class:`~app.domain.models.ai.AIAdvice` is built by the AI advisor
after this object passed schema *and* business validation.
"""

from __future__ import annotations

from pydantic import Field, model_validator

from app.application.ai.constants import (
    MAX_CODING_PROMPT_CHARS,
    MAX_SUMMARY_CHARS,
)
from app.domain.models.ai import RecommendedEnvironment, RemediationItem
from app.domain.models.common import DomainModel

#: Hard ceiling before business validation trims the plan to its own budget.
_MAX_WIRE_PLAN_ITEMS = 50
_MAX_WIRE_LIMITATIONS = 50


class AIAdvicePayload(DomainModel):
    """Structured model response."""

    summary: str = Field(min_length=1, max_length=MAX_SUMMARY_CHARS)
    recommended_environment: RecommendedEnvironment | None = None
    remediation_plan: tuple[RemediationItem, ...] = Field(
        default=(), max_length=_MAX_WIRE_PLAN_ITEMS
    )
    coding_prompt: str | None = Field(default=None, max_length=MAX_CODING_PROMPT_CHARS)
    limitations: tuple[str, ...] = Field(default=(), max_length=_MAX_WIRE_LIMITATIONS)

    @model_validator(mode="after")
    def _check_payload(self) -> AIAdvicePayload:
        if not self.summary.strip():
            raise ValueError("summary must contain visible text")
        return self


__all__ = ["AIAdvicePayload"]
