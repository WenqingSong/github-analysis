"""``AIAdvisorService``: the complete AI advice business flow.

Flow (all modes):

1. resolve the configured ``AIMode``; ``disabled`` never calls a provider and
   returns ``NOT_CONFIGURED``; ``real`` is only served when a real provider has
   been registered (BE-11) — there is no silent fallback to mock output;
2. build a sanitised, bounded :class:`AIContext` from the report;
3. build the versioned prompt (system + structured JSON payload);
4. consult the AI cache / persisted advice for an identical request;
5. call the provider under a per-report lock, with timeout and bounded retries;
6. validate the response (JSON, schema, provenance, references, priority,
   output desensitisation, unsafe directives);
7. store the advice and cache it. Failures are returned as ``FAILED`` advice,
   persisted for observability, and never cached, never served as a hit and
   never mutate the report.

The service never touches the report itself (it is frozen) and never performs
network, filesystem or database IO other than through the injected ports.
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from typing import Final
from uuid import UUID

from app.application.ai.cache import AIAdviceCache, AICacheKey
from app.application.ai.config import AIConfig
from app.application.ai.constants import MAX_ADVICE_LIMITATIONS, MAX_LIMITATION_CHARS
from app.application.ai.context import AIContext, AIContextBuilder
from app.application.ai.errors import AIResponseInvalidError
from app.application.ai.prompts import PromptBuilder, PromptBundle
from app.application.ai.provider_resolver import ProviderIdentity, ProviderResolver
from app.application.ai.sanitizer import AISanitizer
from app.application.ai.validation import ResponseValidator, ValidatedAdvice
from app.core.config import Settings
from app.core.errors import ErrorCode
from app.domain.enums import AIMode, AIStatus
from app.domain.models.ai import AIAdvice, LLMRequest, LLMResponse
from app.domain.models.report import Report
from app.domain.ports.llm import (
    LLMProvider,
    LLMProviderError,
    LLMProviderNotConfiguredError,
    LLMProviderTimeoutError,
)
from app.domain.ports.persistence import AIAdviceStore
from app.domain.ports.support import Clock, Redactor

_ADVICE_NAMESPACE: Final[uuid.UUID] = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")

_DISABLED_PROVIDER: Final[str] = "none"
_DISABLED_ACTION: Final[str] = (
    "AI advice is disabled by configuration (AI_MODE=disabled); no model was called."
)
_REAL_UNAVAILABLE_ACTION: Final[str] = (
    "The real AI provider is not configured or not implemented in this build; "
    "no mock content was substituted."
)


class AIAdvisorService:
    """Generates, validates, caches and stores AI advice for a report."""

    def __init__(
        self,
        *,
        provider_resolver: ProviderResolver,
        advice_store: AIAdviceStore,
        clock: Clock,
        config: AIConfig | None = None,
        redactor: Redactor | None = None,
        sanitizer: AISanitizer | None = None,
        context_builder: AIContextBuilder | None = None,
        prompt_builder: PromptBuilder | None = None,
        validator: ResponseValidator | None = None,
        cache: AIAdviceCache | None = None,
    ) -> None:
        self._config = config or AIConfig()
        self._resolver = provider_resolver
        self._store = advice_store
        self._clock = clock
        self._sanitizer = sanitizer or AISanitizer(redactor=redactor)
        self._context_builder = context_builder or AIContextBuilder(sanitizer=self._sanitizer)
        self._prompt_builder = prompt_builder or PromptBuilder()
        self._validator = validator or ResponseValidator(sanitizer=self._sanitizer)
        self._cache = cache or AIAdviceCache()
        self._locks: dict[UUID, asyncio.Lock] = {}
        self._in_flight: set[UUID] = set()

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        advice_store: AIAdviceStore,
        clock: Clock,
        provider_resolver: ProviderResolver,
        redactor: Redactor | None = None,
    ) -> AIAdvisorService:
        """Assembly helper for BE-07/BE-09 (they own the concrete resolver)."""
        return cls(
            provider_resolver=provider_resolver,
            advice_store=advice_store,
            clock=clock,
            config=AIConfig.from_settings(settings),
            redactor=redactor,
        )

    # -- introspection ---------------------------------------------------
    @property
    def config(self) -> AIConfig:
        return self._config

    @property
    def cache(self) -> AIAdviceCache:
        return self._cache

    @property
    def prompt_version(self) -> str:
        return self._prompt_builder.prompt_version

    def is_generating(self, report_id: UUID) -> bool:
        return report_id in self._in_flight

    def latest_advice(self, report: Report, *, mode: AIMode | None = None) -> AIAdvice | None:
        """Read the newest stored advice (sync port; call from a worker thread)."""
        return self._store.get_latest(report.id, mode=mode)

    def current_status(self, report: Report) -> AIStatus:
        """AI status for this report without mutating it."""
        if self._config.mode is AIMode.disabled:
            return AIStatus.NOT_CONFIGURED
        if report.id in self._in_flight:
            return AIStatus.GENERATING
        stored = self._store.get_latest(report.id, mode=self._config.mode)
        if stored is None:
            return AIStatus.NOT_REQUESTED
        return stored.status

    # -- main entry point ------------------------------------------------
    async def generate(self, report: Report, *, force_regenerate: bool = False) -> AIAdvice:
        """Produce advice for ``report``. Never raises for AI/Provider failures."""
        mode = self._config.mode
        if mode is AIMode.disabled:
            return self._disabled_advice(report)

        identity = self._resolver.resolve(mode)
        if not self._resolver.is_available(mode):
            return self._failed_advice(
                report,
                identity=identity,
                context=None,
                prompt_version=self._prompt_builder.prompt_version,
                context_hash="unavailable",
                error_code=ErrorCode.AI_NOT_CONFIGURED,
                reason=_REAL_UNAVAILABLE_ACTION,
                persist=True,
            )

        try:
            context = self._context_builder.build(report)
            bundle = self._prompt_builder.build(context)
        except ValueError as exc:  # pragma: no cover - configuration error path
            return self._failed_advice(
                report,
                identity=identity,
                context=None,
                prompt_version=self._prompt_builder.prompt_version,
                context_hash="unavailable",
                error_code=ErrorCode.AI_PROVIDER_FAILED,
                reason=f"The AI context could not be prepared: {exc}",
                persist=True,
            )

        if not force_regenerate:
            reusable = self._reusable(
                report,
                identity=identity,
                prompt_version=bundle.prompt_version,
                context_hash=context.context_hash,
            )
            if reusable is not None:
                return reusable

        async with self._lock_for(report.id):
            if not force_regenerate:
                reusable = self._reusable(
                    report,
                    identity=identity,
                    prompt_version=bundle.prompt_version,
                    context_hash=context.context_hash,
                )
                if reusable is not None:
                    return reusable
            self._in_flight.add(report.id)
            try:
                return await self._generate_once(report, identity, context, bundle)
            finally:
                self._in_flight.discard(report.id)

    # -- generation ------------------------------------------------------
    async def _generate_once(
        self,
        report: Report,
        identity: ProviderIdentity,
        context: AIContext,
        bundle: PromptBundle,
    ) -> AIAdvice:
        provider = self._resolver.create(identity.mode)
        request = LLMRequest(
            request_id=self._request_id(report.id, bundle.prompt_version, context.context_hash),
            prompt_version=bundle.prompt_version,
            system_prompt=bundle.system_prompt,
            user_prompt=bundle.user_prompt,
            response_schema_id=bundle.response_schema_id,
            max_tokens=bundle.max_tokens,
            temperature=bundle.temperature,
            metadata={
                "report_id": str(report.id),
                "provider_mode": identity.mode.value,
                "prompt_version": bundle.prompt_version,
                "context_hash": context.context_hash[:40],
                "task": "ai_advice",
            },
        )

        try:
            response = await self._call_provider(provider, request)
        except LLMProviderNotConfiguredError as exc:
            return self._failed_advice(
                report,
                identity=identity,
                context=context,
                prompt_version=bundle.prompt_version,
                context_hash=context.context_hash,
                error_code=ErrorCode.AI_NOT_CONFIGURED,
                reason=self._safe_reason(exc, _REAL_UNAVAILABLE_ACTION),
                persist=True,
            )
        except (LLMProviderTimeoutError, TimeoutError):
            return self._failed_advice(
                report,
                identity=identity,
                context=context,
                prompt_version=bundle.prompt_version,
                context_hash=context.context_hash,
                error_code=ErrorCode.AI_PROVIDER_FAILED,
                reason=(
                    f"The AI provider did not answer within {self._config.timeout_seconds:g}s."
                ),
                persist=True,
            )
        except LLMProviderError as exc:
            return self._failed_advice(
                report,
                identity=identity,
                context=context,
                prompt_version=bundle.prompt_version,
                context_hash=context.context_hash,
                error_code=ErrorCode.AI_PROVIDER_FAILED,
                reason=self._safe_reason(exc, "The AI provider failed."),
                persist=True,
            )

        try:
            self._validator.check_provenance(
                response,
                expected_mode=identity.mode,
                expected_request_id=request.request_id,
            )
            payload = self._validator.parse(response.text)
            validated = self._validator.validate(payload, context)
        except AIResponseInvalidError as exc:
            return self._failed_advice(
                report,
                identity=identity,
                context=context,
                prompt_version=bundle.prompt_version,
                context_hash=context.context_hash,
                error_code=ErrorCode.AI_RESPONSE_INVALID,
                reason=f"The model response was rejected ({exc.kind}): {exc.reason}",
                persist=True,
            )

        advice = self._completed_advice(
            report,
            identity=identity,
            context=context,
            bundle=bundle,
            response=response,
            validated=validated,
        )
        stored = self._persist(advice)
        if stored.status is AIStatus.COMPLETED:
            self._cache.put(
                self._cache_key(report.id, identity, bundle.prompt_version, context.context_hash),
                stored,
            )
        return stored

    async def _call_provider(self, provider: LLMProvider, request: LLMRequest) -> LLMResponse:
        attempts = self._config.max_retries + 1
        last_error: Exception | None = None
        for attempt in range(attempts):
            try:
                return await asyncio.wait_for(
                    provider.generate(request), timeout=self._config.timeout_seconds
                )
            except LLMProviderNotConfiguredError:
                raise
            except (LLMProviderTimeoutError, TimeoutError) as exc:
                last_error = exc
            except LLMProviderError as exc:
                last_error = exc
            if attempt + 1 < attempts and self._config.retry_backoff_seconds:
                await asyncio.sleep(self._config.retry_backoff_seconds)
        if last_error is None:  # pragma: no cover - defensive
            raise LLMProviderError("AI provider failed without an error")
        raise last_error

    # -- advice construction --------------------------------------------
    def _completed_advice(
        self,
        report: Report,
        *,
        identity: ProviderIdentity,
        context: AIContext,
        bundle: PromptBundle,
        response: LLMResponse,
        validated: ValidatedAdvice,
    ) -> AIAdvice:
        limitations = [
            *validated.limitations,
            *self._source_limitations(identity, report),
            *(context.limitations[:4] if not validated.limitations else ()),
        ]
        return AIAdvice(
            id=self._advice_id(
                report.id,
                identity,
                bundle.prompt_version,
                context.context_hash,
                AIStatus.COMPLETED,
                None,
            ),
            report_id=report.id,
            status=AIStatus.COMPLETED,
            model=response.model,
            prompt_version=bundle.prompt_version,
            provider_mode=identity.mode,
            simulated=response.simulated,
            summary=validated.summary,
            recommended_environment=validated.recommended_environment,
            remediation_plan=validated.remediation_plan,
            coding_prompt=validated.coding_prompt,
            limitations=self._merge_limitations(limitations),
            error_code=None,
            created_at=self._clock.now(),
        )

    def _failed_advice(
        self,
        report: Report,
        *,
        identity: ProviderIdentity,
        context: AIContext | None,
        prompt_version: str,
        context_hash: str,
        error_code: ErrorCode,
        reason: str,
        persist: bool,
    ) -> AIAdvice:
        limitations = [self._sanitize_limitation(reason)]
        if context is not None:
            limitations.extend(self._sanitize_limitation(text) for text in context.limitations[:4])
        advice = AIAdvice(
            id=self._advice_id(
                report.id,
                identity,
                prompt_version,
                context_hash,
                AIStatus.FAILED,
                error_code.value,
            ),
            report_id=report.id,
            status=AIStatus.FAILED,
            model=identity.model,
            prompt_version=prompt_version,
            provider_mode=identity.mode,
            simulated=identity.mode is AIMode.mock,
            summary="",
            recommended_environment=None,
            remediation_plan=(),
            coding_prompt=None,
            limitations=self._merge_limitations(limitations),
            error_code=error_code.value,
            created_at=self._clock.now(),
        )
        return self._persist(advice) if persist else advice

    def _disabled_advice(self, report: Report) -> AIAdvice:
        identity = ProviderIdentity(
            provider=_DISABLED_PROVIDER,
            model=self._config.unavailable_model_label,
            mode=AIMode.disabled,
        )
        return AIAdvice(
            id=self._advice_id(
                report.id,
                identity,
                self._prompt_builder.prompt_version,
                "disabled",
                AIStatus.NOT_CONFIGURED,
                ErrorCode.AI_NOT_CONFIGURED.value,
            ),
            report_id=report.id,
            status=AIStatus.NOT_CONFIGURED,
            model=identity.model,
            prompt_version=self._prompt_builder.prompt_version,
            provider_mode=AIMode.disabled,
            simulated=True,
            summary="",
            limitations=(_DISABLED_ACTION,),
            error_code=ErrorCode.AI_NOT_CONFIGURED.value,
            created_at=self._clock.now(),
        )

    def _source_limitations(self, identity: ProviderIdentity, report: Report) -> tuple[str, ...]:
        base = (
            f"Advice covers only the committed snapshot of commit {report.commit_sha}; "
            "uncommitted files and git history were not scanned."
        )
        if identity.mode is AIMode.mock:
            return (
                f"Simulated advice: provider_mode=mock, model={identity.model}. "
                "It was produced by the RepoLens mock provider, not by a real model.",
                base,
            )
        return (base,)

    # -- persistence / cache --------------------------------------------
    def _persist(self, advice: AIAdvice) -> AIAdvice:
        existing = self._store.get_latest(advice.report_id, mode=advice.provider_mode)
        if existing is not None and existing.id == advice.id:
            return existing
        # A store may enforce uniqueness of (report_id, mode, prompt_version) and
        # reject an identical immutable row written by a concurrent request.
        with contextlib.suppress(ValueError):
            self._store.save(advice)
        return advice

    def _reusable(
        self,
        report: Report,
        *,
        identity: ProviderIdentity,
        prompt_version: str,
        context_hash: str,
    ) -> AIAdvice | None:
        key = self._cache_key(report.id, identity, prompt_version, context_hash)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        stored = self._store.get_latest(report.id, mode=identity.mode)
        if stored is None or stored.status is not AIStatus.COMPLETED:
            return None
        if stored.prompt_version != prompt_version or stored.model != identity.model:
            return None
        expected_id = self._advice_id(
            report.id,
            identity,
            prompt_version,
            context_hash,
            AIStatus.COMPLETED,
            None,
        )
        if stored.id != expected_id:
            return None
        self._cache.put(key, stored)
        return stored

    @staticmethod
    def _cache_key(
        report_id: UUID,
        identity: ProviderIdentity,
        prompt_version: str,
        context_hash: str,
    ) -> AICacheKey:
        return AICacheKey(
            report_id=report_id,
            provider_mode=identity.mode,
            provider=identity.provider,
            model=identity.model,
            prompt_version=prompt_version,
            context_hash=context_hash,
        )

    # -- helpers ---------------------------------------------------------
    def _lock_for(self, report_id: UUID) -> asyncio.Lock:
        lock = self._locks.get(report_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[report_id] = lock
        return lock

    def _advice_id(
        self,
        report_id: UUID,
        identity: ProviderIdentity,
        prompt_version: str,
        context_hash: str,
        status: AIStatus,
        error_code: str | None,
    ) -> UUID:
        """Deterministic id: identical inputs always produce the same advice row."""
        seed = "|".join(
            (
                "repolens/ai-advice",
                str(report_id),
                identity.mode.value,
                identity.provider,
                identity.model,
                prompt_version,
                context_hash,
                status.value,
                error_code or "-",
            )
        )
        return uuid.uuid5(_ADVICE_NAMESPACE, seed)

    def _request_id(self, report_id: UUID, prompt_version: str, context_hash: str) -> UUID:
        return uuid.uuid5(
            _ADVICE_NAMESPACE,
            f"repolens/ai-request|{report_id}|{prompt_version}|{context_hash}",
        )

    def _sanitize_limitation(self, text: str | None) -> str:
        return self._sanitizer.sanitize(
            text or "AI advice failed.", max_length=MAX_LIMITATION_CHARS
        ).text

    def _safe_reason(self, error: Exception, fallback: str) -> str:
        message = str(error).strip()
        if not message:
            return fallback
        return self._sanitizer.sanitize(message, max_length=MAX_LIMITATION_CHARS).text or fallback

    @staticmethod
    def _merge_limitations(limitations: list[str]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item for item in limitations if item))[:MAX_ADVICE_LIMITATIONS]


def advice_error_code(advice: AIAdvice) -> ErrorCode | None:
    """Map a stored advice back to a stable error code (helper for BE-07)."""
    raw = advice.error_code
    if not raw:
        return None
    try:
        return ErrorCode(raw)
    except ValueError:
        return None


__all__ = ["AIAdvisorService", "advice_error_code"]
