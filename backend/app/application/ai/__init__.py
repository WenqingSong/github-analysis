"""AI application layer (BE-08).

Public surface for BE-07 (API/orchestration) and BE-09 (assembly):

* :class:`AIAdvisorService` — the injectable business service;
* :class:`AIConfig` — mode/timeout/retry settings mirroring ``Settings``;
* :class:`AIContextBuilder` / :class:`PromptBuilder` — decoupled for testing;
* :class:`ResponseValidator` — the single validation entry point for model output;
* :class:`ProviderResolver` / :class:`ProviderIdentity` — provider seam (BE-11).
"""

from __future__ import annotations

from app.application.ai.cache import AIAdviceCache, AICacheKey
from app.application.ai.config import AIConfig
from app.application.ai.constants import PROMPT_VERSION, RESPONSE_SCHEMA_ID
from app.application.ai.context import AIContext, AIContextBuilder
from app.application.ai.errors import AIResponseInvalidError
from app.application.ai.prompts import OUTPUT_CONTRACT, SYSTEM_PROMPT, PromptBuilder, PromptBundle
from app.application.ai.provider_resolver import ProviderIdentity, ProviderResolver
from app.application.ai.sanitizer import AISanitizer, SanitizedText
from app.application.ai.schemas import AIAdvicePayload
from app.application.ai.service import AIAdvisorService, advice_error_code
from app.application.ai.validation import ResponseValidator, ValidatedAdvice

__all__ = [
    "OUTPUT_CONTRACT",
    "PROMPT_VERSION",
    "RESPONSE_SCHEMA_ID",
    "SYSTEM_PROMPT",
    "AIAdviceCache",
    "AIAdvicePayload",
    "AIAdvisorService",
    "AICacheKey",
    "AIConfig",
    "AIContext",
    "AIContextBuilder",
    "AIResponseInvalidError",
    "AISanitizer",
    "PromptBuilder",
    "PromptBundle",
    "ProviderIdentity",
    "ProviderResolver",
    "ResponseValidator",
    "SanitizedText",
    "ValidatedAdvice",
    "advice_error_code",
]
