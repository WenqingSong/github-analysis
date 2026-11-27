"""LLM provider port. Provider = transport only.

Prompt construction, redaction, response schema validation and cross-checking
finding references belong to the AI advisor (BE-08), never to the provider.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from app.domain.enums import AIMode
from app.domain.models.ai import LLMRequest, LLMResponse


class LLMProviderError(Exception):
    """Transport/provider failure. The advisor maps it to AI_PROVIDER_FAILED."""


class LLMProviderNotConfiguredError(LLMProviderError):
    """No credentials/base URL/model configured (``AI_NOT_CONFIGURED``)."""


class LLMProviderTimeoutError(LLMProviderError):
    """Provider exceeded ``AI_TIMEOUT_SECONDS``."""


@runtime_checkable
class LLMProvider(Protocol):
    """Async model transport.

    Contract:
    * returns a fully populated :class:`LLMResponse` or raises ``LLMProviderError``;
    * must not retry indefinitely (retry policy lives in the advisor);
    * must not log or echo ``LLMRequest.user_prompt`` content;
    * ``mode`` must match the provider implementation (mock/real);
    * real providers must never silently fall back to mock output.
    """

    provider: str
    mode: AIMode

    async def generate(self, request: LLMRequest) -> LLMResponse: ...


__all__ = [
    "LLMProvider",
    "LLMProviderError",
    "LLMProviderNotConfiguredError",
    "LLMProviderTimeoutError",
]
