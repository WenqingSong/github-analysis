"""AI advice cache: key derivation and bounded success-only storage.

Isolation rules (mandatory):

* one entry per ``(report_id, provider_mode, provider, model, prompt_version,
  context_hash)`` — a mock result can never answer a real-mode request, and a
  prompt or sanitiser change can never reuse stale advice;
* only ``COMPLETED`` advice is cacheable; failures are never served as a hit;
* the cache is in-process and bounded, so it cannot grow without limit.

Persistence (``AIAdviceStore``) is a separate concern: it keeps the immutable
advice history, while this cache avoids duplicate model calls.
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from dataclasses import dataclass
from uuid import UUID

from app.domain.enums import AIMode, AIStatus
from app.domain.models.ai import AIAdvice


@dataclass(frozen=True, slots=True)
class AICacheKey:
    """Full isolation key for one generated advice."""

    report_id: UUID
    provider_mode: AIMode
    provider: str
    model: str
    prompt_version: str
    context_hash: str

    def to_string(self) -> str:
        return "|".join(
            (
                str(self.report_id),
                self.provider_mode.value,
                self.provider,
                self.model,
                self.prompt_version,
                self.context_hash,
            )
        )

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.to_string().encode("utf-8")).hexdigest()


class AIAdviceCache:
    """Bounded LRU cache that refuses to store non-completed advice."""

    def __init__(self, max_entries: int = 128) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max_entries = max_entries
        self._entries: OrderedDict[AICacheKey, AIAdvice] = OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, key: AICacheKey) -> AIAdvice | None:
        advice = self._entries.get(key)
        if advice is None:
            return None
        if advice.status is not AIStatus.COMPLETED:
            del self._entries[key]
            return None
        self._entries.move_to_end(key)
        return advice

    def put(self, key: AICacheKey, advice: AIAdvice) -> None:
        if advice.status is not AIStatus.COMPLETED or advice.report_id != key.report_id:
            return
        self._entries[key] = advice
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def discard(self, key: AICacheKey) -> None:
        self._entries.pop(key, None)

    def clear(self) -> None:
        self._entries.clear()


__all__ = ["AIAdviceCache", "AICacheKey"]
